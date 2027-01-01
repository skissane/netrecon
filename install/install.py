#!/usr/bin/env python3
"""Install netrecon on this host (PLAN.md section 9).

Run it once as ``sudo ./install/install.py`` from a checkout of the repository.
It gets the image, copies this script and the rest of the commit's host files
out of it into ``/opt/netrecon/releases/<commit>``, and runs that copy, which
points ``/opt/netrecon/current`` at its release and does the rest: it detects
the network, writes the env file, the Compose file, the systemd units and
``/usr/local/sbin/netrecon-upgrade``, creates the data directories and starts
the service. The checkout isn't used after that.
Running ``sudo netrecon-upgrade`` is the upgrade; ``--image`` installs another
commit's release, ``--dry-run`` prints the env file it would write and changes
nothing, ``--check`` checks the installed stack's health, and ``--uninstall``
(with ``--purge``) removes it again.

It uses only the standard library and runs on the host's own Python, so it must
keep working on Python 3.12 (Ubuntu 24.04's): ruff checks it against 3.12.
"""

import argparse
import dataclasses
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
IMAGE_REPOSITORY = "ghcr.io/skissane/netrecon"
# What --build tags its images as, followed by ``:local-<commit>``.
LOCAL_IMAGE_REPOSITORY = "netrecon"
WEB_PORT = 8000
SERVICE = "netrecon"
UPGRADE_SERVICE = f"{SERVICE}-upgrade.service"
UPGRADE_PATH = f"{SERVICE}-upgrade.path"
# The netrecon user and group inside the image (see the Dockerfile).
APP_UID = 10001
APP_GID = 10001
# How many of netrecon's images to keep when pruning older ones; each kept image's release is kept too.
IMAGES_KEPT = 3
# Where the image keeps the host files (install/ and compose/compose.yaml); see the Dockerfile.
IMAGE_HOST_DIR = "/app/host"
# The commit in an image tag install.py pulls or builds.
IMAGE_TAG = re.compile(r"(?:sha|local)-([0-9a-f]{40})")
# As in upgrade.py, which reads the markers to time each phase of an upgrade.
PHASES_ENV = "NETRECON_UPGRADE_PHASES"
PHASE_MARKER = "::netrecon-phase::"
DATABASE_NAME = "netrecon.sqlite3"


@dataclasses.dataclass(frozen=True)
class Paths:
    """Where install.py puts things on the host (PLAN.md section 3); tests point them somewhere else."""

    compose_dir: Path = Path("/opt/netrecon")
    config_dir: Path = Path("/etc/opt/netrecon")
    state_dir: Path = Path("/var/opt/netrecon")
    unit_file: Path = Path(f"/etc/systemd/system/{SERVICE}.service")
    upgrade_script: Path = Path("/usr/local/sbin/netrecon-upgrade")

    @property
    def compose_file(self) -> Path:
        return self.compose_dir / "compose.yaml"

    @property
    def releases_dir(self) -> Path:
        return self.compose_dir / "releases"

    @property
    def current(self) -> Path:
        """The link to the release that's installed."""
        return self.compose_dir / "current"

    @property
    def env_file(self) -> Path:
        return self.config_dir / "netrecon.env"

    @property
    def data_dir(self) -> Path:
        return self.state_dir / "db"

    @property
    def upgrade_dir(self) -> Path:
        return self.state_dir / "upgrade"

    @property
    def upgrade_unit_file(self) -> Path:
        return self.unit_file.parent / UPGRADE_SERVICE

    @property
    def upgrade_path_file(self) -> Path:
        return self.unit_file.parent / UPGRADE_PATH


ENV_FILE = Paths().env_file

# The env file's keys, in the order install.py writes them.
ENV_KEYS = (
    "NETRECON_IMAGE",
    "NETRECON_DATA_DIR",
    "NETRECON_UPGRADE_DIR",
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
    "NETRECON_HOST_IPS",
)

# Written on first install only, since the migrate service uses it only to create the netadmin user.
PASSWORD_KEY = "NETRECON_INITIAL_ADMIN_PASSWORD"

# Optional: set only by their flags, then kept.
PUBLIC_HOSTS_KEY = "NETRECON_PUBLIC_HOSTS"
CF_ACCESS_TEAM_KEY = "NETRECON_CF_ACCESS_TEAM_DOMAIN"
CF_ACCESS_AUD_KEY = "NETRECON_CF_ACCESS_AUD"
CF_TOKEN_KEY = "NETRECON_CF_API_TOKEN"
CF_DEPLOY_AUD_KEY = "NETRECON_CF_DEPLOY_AUD"
CF_DEPLOY_CLIENTS_KEY = "NETRECON_CF_DEPLOY_CLIENT_IDS"
CF_REST_API_AUD_KEY = "NETRECON_CF_REST_API_AUD"
CF_REST_API_CLIENTS_KEY = "NETRECON_CF_REST_API_CLIENT_IDS"
OPTIONAL_KEYS = (
    PUBLIC_HOSTS_KEY,
    CF_ACCESS_TEAM_KEY,
    CF_ACCESS_AUD_KEY,
    CF_TOKEN_KEY,
    CF_DEPLOY_AUD_KEY,
    CF_DEPLOY_CLIENTS_KEY,
    CF_REST_API_AUD_KEY,
    CF_REST_API_CLIENTS_KEY,
)
# A Cloudflare Access service token's client ID.
CLIENT_ID = re.compile(r"[A-Za-z0-9._-]+")

# One hostname, as settings.py accepts it.
HOSTNAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*")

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
        raise InstallError(f"expected one interface from `ip -j addr show dev`, got {len(entries)}")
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
    host_addresses: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]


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
        raise InstallError(f"{link.name}: no global IPv4 address")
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


def _stable_host_addresses(link: Link) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """The link's non-temporary, non-deprecated, non-tentative LAN addresses."""
    return tuple(
        address.interface.ip
        for address in link.addresses
        if address.scope in ("global", "link") and not (address.temporary or address.deprecated or address.tentative)
    )


def detect_network(link: Link, route: Route | None, overrides: Overrides) -> Network:
    """Work out the LAN's settings from the interface and its default route."""
    if link.link_type != "ether" or link.mac is None:
        raise InstallError(f"{link.name}: not an Ethernet interface (link type {link.link_type})")
    gateway = overrides.gateway or (route.gateway if route else None)
    ipv4 = _ipv4_interface(link, gateway)
    if gateway is None:
        raise InstallError(f"{link.name}: no default gateway; use --gateway")
    if gateway not in ipv4.network:
        raise InstallError(f"gateway {gateway} is not in {link.name} subnet {ipv4.network}")
    subnet6 = overrides.ipv6_prefix or _ipv6_prefix(link)
    if subnet6 is None:
        raise InstallError(f"{link.name}: no stable global IPv6 address; use --ipv6-prefix to give the LAN's /64")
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
        host_addresses=_stable_host_addresses(link),
    )


def parse_ip_range(text: str, network: Network) -> ipaddress.IPv4Network:
    """Check the collector's IP range (CIDR, or one address as a /32) fits the LAN and holds no address in use.

    Docker gives the collector the first free address in the range, so a /32 pins it to that address.
    """
    try:
        ip_range = ipaddress.IPv4Network(text.strip())
    except ValueError as error:
        raise InstallError(f"invalid IP range {text.strip()!r}: {error}") from None
    if not ip_range.subnet_of(network.subnet) or ip_range == network.subnet:
        raise InstallError(f"IP range {ip_range} is not inside subnet {network.subnet}")
    if ip_range.num_addresses > MAX_RANGE_ADDRESSES:
        raise InstallError(f"IP range {ip_range} is too large (at most {MAX_RANGE_ADDRESSES} addresses)")
    taken = [network.gateway, *network.host_ips, network.subnet.network_address, network.subnet.broadcast_address]
    for address in taken:
        if address in ip_range:
            raise InstallError(f"IP range {ip_range} includes {address}, which is in use")
    return ip_range


def parse_ipv6_prefix(text: str) -> ipaddress.IPv6Network:
    """Parse ``--ipv6-prefix``, which must be a /64."""
    try:
        prefix = ipaddress.IPv6Network(text)
    except ValueError as error:
        raise InstallError(f"invalid --ipv6-prefix {text!r}: {error}") from None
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
    ordered = (*ENV_KEYS, *OPTIONAL_KEYS, PASSWORD_KEY)
    known = [key for key in ordered if key in values]
    extra = sorted(key for key in values if key not in ordered)
    lines.extend(f"{key}={values[key]}" for key in [*known, *extra])
    return "\n".join(lines) + "\n"


def time_zone_from_localtime(target: str) -> str | None:
    """The zone name from the target of the ``/etc/localtime`` symlink, such as ``Etc/UTC``."""
    marker = "/zoneinfo/"
    if marker not in target:
        return None
    return target.split(marker, 1)[1].removeprefix("posix/") or None


def required_variables(compose: str) -> set[str]:
    """The variables a Compose file can't do without: those it uses as ``${NAME:?message}``."""
    return set(re.findall(r"\$\{(\w+):\?", compose))


# --- The systemd unit and the images ------------------------------------------------------------------------------


def compose_command(docker: str, paths: Paths, env_file: Path) -> list[str]:
    """The start of every ``docker compose`` command for the installed stack."""
    return [docker, "compose", "--env-file", str(env_file), "-f", str(paths.compose_file)]


def render_unit(docker: str, paths: Paths, env_file: Path) -> str:
    """The systemd unit that starts the Compose stack at boot and stops it at shutdown."""
    compose = " ".join(compose_command(docker, paths, env_file))
    return f"""# Written by netrecon's install.py; it's replaced on every run.
[Unit]
Description=netrecon home network reconnaissance
Requires=docker.service
Wants=network-online.target
After=docker.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory={paths.compose_dir}
ExecStart={compose} up -d --remove-orphans
ExecStop={compose} down

[Install]
WantedBy=multi-user.target
"""


def render_upgrade_script(release: Path) -> str:
    """The wrapper installed at /usr/local/sbin/netrecon-upgrade, running ``release``'s upgrade.py."""
    script = shlex.quote(str(release / "install" / "upgrade.py"))
    return (
        "#!/bin/sh\n"
        "# Written by netrecon's install.py; it's replaced on every run.\n"
        f'exec /usr/bin/env python3 {script} "$@"\n'
    )


def render_upgrade_path(request_file: Path) -> str:
    """The systemd path unit that triggers netrecon-upgrade.service when the request file changes."""
    return f"""# Written by netrecon's install.py; it's replaced on every run.
[Unit]
Description=Watch for netrecon upgrade requests

[Path]
PathChanged={request_file}
Unit={UPGRADE_SERVICE}

[Install]
WantedBy=multi-user.target
"""


def render_upgrade_service(upgrade_dir: Path, upgrade_script: Path, release: Path) -> str:
    """The systemd oneshot service that runs netrecon-upgrade and records its status."""
    runner = shlex.quote(str(release / "install" / "upgrade.py"))
    dir_arg = shlex.quote(str(upgrade_dir))
    script_arg = shlex.quote(str(upgrade_script))
    return f"""# Written by netrecon's install.py; it's replaced on every run.
[Unit]
Description=Upgrade netrecon
Requires=docker.service
Wants=network-online.target
After=docker.service network-online.target

[Service]
Type=oneshot
TimeoutStartSec=30min
ExecStart=/usr/bin/env python3 {runner} --service --upgrade-dir {dir_arg} --upgrade-script {script_arg}
"""


@dataclasses.dataclass(frozen=True)
class Image:
    """One line of ``docker image ls --format '{{json .}}'``."""

    reference: str
    created: datetime


def parse_images(text: str) -> list[Image]:
    """Parse ``docker image ls --format '{{json .}}'`` output, skipping untagged images."""
    images = []
    for line in text.splitlines():
        if not line.strip():
            continue
        entry: dict[str, Any] = json.loads(line)
        repository, tag = entry.get("Repository", ""), entry.get("Tag", "")
        if "<none>" in (repository, tag):
            continue
        # Such as "2026-11-29 10:00:00 +0000 UTC": the zone's name at the end is redundant.
        created = datetime.strptime(entry["CreatedAt"].rsplit(" ", 1)[0], "%Y-%m-%d %H:%M:%S %z")
        images.append(Image(f"{repository}:{tag}", created))
    return images


def is_netrecon_image(reference: str) -> bool:
    """Whether install.py pulled or built the image: a ``sha-`` tag from GHCR or a ``local-`` one from --build."""
    repository, _, tag = reference.rpartition(":")
    return (repository == IMAGE_REPOSITORY and tag.startswith("sha-")) or (
        repository == LOCAL_IMAGE_REPOSITORY and tag.startswith("local-")
    )


def image_commit(reference: str) -> str | None:
    """The commit in a ``sha-`` or ``local-`` tag, or None for any other tag."""
    match = IMAGE_TAG.fullmatch(reference.rpartition(":")[2])
    return match.group(1) if match else None


def images_to_prune(images: Iterable[Image], current: str, keep: int = IMAGES_KEPT) -> list[str]:
    """netrecon's images other than the ``keep`` newest, never including the one in use."""
    ours = sorted(
        (image for image in images if is_netrecon_image(image.reference)), key=lambda image: image.created, reverse=True
    )
    return [image.reference for image in ours[keep:] if image.reference != current]


# --- Talking to the host ------------------------------------------------------------------------------------------


class System:
    """Everything install.py reads from or does to the host, so tests can replace it."""

    def run(self, args: Sequence[str], *, timeout: float = 60, show_output: bool = False) -> str:
        """Run a command and return its output, raising InstallError if it can't run or fails.

        With ``show_output``, the command writes to the terminal instead (for progress, such as a pull's), and
        this returns "".
        """
        capture = not show_output
        try:
            result = subprocess.run(list(args), capture_output=capture, text=True, timeout=timeout)
        except FileNotFoundError:
            raise InstallError(f"{args[0]}: command not found") from None
        except subprocess.TimeoutExpired:
            raise InstallError(f"`{' '.join(args)}` took too long") from None
        if result.returncode != 0:
            detail = (result.stderr or "").strip() or f"exit status {result.returncode}"
            raise InstallError(f"`{' '.join(args)}` failed: {detail}")
        return result.stdout or ""

    def succeeds(self, args: Sequence[str]) -> bool:
        """Whether a command runs and exits with status 0, such as ``systemctl is-active``."""
        try:
            return subprocess.run(list(args), capture_output=True, timeout=60).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def which(self, command: str) -> str | None:
        return shutil.which(command)

    def is_root(self) -> bool:
        return os.geteuid() == 0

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

    def now(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def http_get(self, url: str) -> tuple[int, str]:
        """The status and body of a GET, with status 0 and the reason if there's no answer at all."""
        try:
            with urllib.request.urlopen(url, timeout=10) as response:
                return response.status, response.read().decode(errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")
        except OSError as error:
            return 0, str(getattr(error, "reason", error))

    def ask(self, prompt: str) -> str:
        # On stderr, like the rest of the conversation, so stdout has only the env file.
        print(prompt, end="", file=sys.stderr, flush=True)
        return input()

    def warn(self, message: str) -> None:
        print(f"install.py: warning: {message}", file=sys.stderr)

    def say(self, message: str) -> None:
        print(message, flush=True)

    def phase(self, name: str) -> None:
        """Mark the start of a phase, for the upgrade service's timings (``upgrade.py``'s ``mark_phase``)."""
        if os.environ.get(PHASES_ENV):
            print(f"{PHASE_MARKER}{name}", flush=True)

    # Files and directories. Tests use these as they are, on a temporary directory, except for chown.

    def read_text(self, path: Path) -> str | None:
        try:
            return path.read_text()
        except FileNotFoundError:
            return None

    def write_file(self, path: Path, text: str, mode: int) -> bool:
        """Write ``text`` to ``path`` with ``mode`` (atomically, by renaming), unless it's there already.

        Returns whether anything changed.
        """
        if self.read_text(path) == text and (path.stat().st_mode & 0o7777) == mode:
            return False
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, mode)
        with os.fdopen(fd, "w") as file:
            file.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        return True

    def make_dir(self, path: Path, mode: int, owner: tuple[int, int] | None = None) -> None:
        """Create ``path`` if it's missing, and set its owner and mode (with no umask) either way."""
        path.mkdir(parents=True, exist_ok=True)
        if owner is not None:
            # Before the mode, so changing the owner can't clear the setgid bit.
            self.chown(path, *owner)
        os.chmod(path, mode)

    def ensure_file(self, path: Path, mode: int, owner: tuple[int, int] | None = None) -> None:
        """Create ``path`` empty if missing, and set its owner and mode only when they differ."""
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
            os.close(fd)
        st = path.stat()
        if owner is not None and (st.st_uid, st.st_gid) != owner:
            self.chown(path, *owner)
        if (st.st_mode & 0o7777) != mode:
            os.chmod(path, mode)

    def chown(self, path: Path, uid: int, gid: int) -> None:
        os.chown(path, uid, gid)

    def chmod_if_exists(self, path: Path, mode: int) -> bool:
        """Set ``path``'s mode if it exists and has another, returning whether it did."""
        try:
            current = path.stat().st_mode & 0o7777
        except FileNotFoundError:
            return False
        if current == mode:
            return False
        os.chmod(path, mode)
        return True

    def exists(self, path: Path) -> bool:
        return path.exists()

    def list_dir(self, path: Path) -> list[Path]:
        """The entries in ``path``, or none if it's missing."""
        try:
            return sorted(path.iterdir())
        except FileNotFoundError:
            return []

    def link(self, path: Path, target: Path) -> bool:
        """Point the symbolic link ``path`` at ``target`` (atomically, by renaming), returning whether it changed."""
        if path.is_symlink() and Path(os.readlink(path)) == target:
            return False
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(target)
        os.replace(temporary, path)
        return True

    def own_tree(self, path: Path) -> None:
        """Make everything under ``path`` root's, with directories and executables 0755 and other files 0644, so only
        root can change it."""
        for directory, subdirectories, files in os.walk(path):
            links = [name for name in (*subdirectories, *files) if Path(directory, name).is_symlink()]
            if links:
                raise InstallError(f"{Path(directory, links[0])}: unexpected symbolic link")
            self.chown(Path(directory), 0, 0)
            os.chmod(directory, 0o755)
            for name in files:
                file = Path(directory, name)
                executable = file.stat().st_mode & stat.S_IXUSR
                self.chown(file, 0, 0)
                # Scripts stay runnable as ``sudo /opt/netrecon/current/install/install.py``.
                os.chmod(file, 0o755 if executable else 0o644)

    def run_installer(self, script: Path, args: Sequence[str]) -> int:
        """Run another ``install.py`` in a fresh Python process, sharing the terminal, and return its exit status."""
        return subprocess.run([sys.executable, str(script), *args]).returncode

    def rename(self, source: Path, destination: Path) -> None:
        os.replace(source, destination)

    def remove(self, path: Path) -> bool:
        """Remove a file or a whole directory, returning whether there was one."""
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
            return True
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        return True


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
        raise InstallError("no IPv4 default route; use --interface")
    if system.is_wireless(interface):
        raise InstallError(f"{interface}: Wi-Fi interfaces are not supported (macvlan needs a wired interface)")
    link = parse_link(system.run(["ip", "-j", "addr", "show", "dev", interface]))
    return detect_network(link, route, overrides)


def ask_ip_range(system: System, network: Network, previous: str | None) -> str:
    if not system.interactive():
        raise InstallError("no terminal to prompt on; use --ip-range")
    print(
        "The collector needs its own IPv4 address, outside the router's DHCP pool.",
        file=sys.stderr,
    )
    hint = f" [{previous}]" if previous else f" (an address in {network.subnet}, or a /32)"
    given = system.ask(f"IP range for the collector{hint}: ").strip() or previous
    if not given:
        raise InstallError("no IP range given")
    return given


def check_ip_range_unused(system: System, network: Network, ip_range: ipaddress.IPv4Network, *, dry_run: bool) -> None:
    """Raise if any address in ``ip_range`` answers ARP."""
    try:
        answered = system.arp_probe(network.interface, network.mac, network.host_ip, list(ip_range))
    except PermissionError:
        if not dry_run:
            raise InstallError("the ARP check needs root; run with sudo") from None
        system.warn(f"skipping ARP check of {ip_range} (needs root)")
        return
    if answered:
        found = ", ".join(f"{ip} ({mac})" for ip, mac in sorted(answered.items()))
        raise InstallError(f"addresses in {ip_range} are in use: {found}")


def choose_ip_range(
    system: System, network: Network, given: str | None, previous: str | None, *, yes: bool, dry_run: bool
) -> ipaddress.IPv4Network:
    """The collector's IP range: from ``--ip-range`` or asked for, then checked with ARP and confirmed."""
    ip_range = parse_ip_range(given if given is not None else ask_ip_range(system, network, previous), network)
    check_ip_range_unused(system, network, ip_range, dry_run=dry_run)
    if not yes:
        if not system.interactive():
            raise InstallError("no terminal to prompt on; use --yes to confirm the IP range")
        answer = system.ask(
            f"No ARP replies from {ip_range} (devices that are off don't reply).\n"
            f"Is {ip_range} outside the router's DHCP pool? [y/N] "
        )
        if answer.strip().lower() not in ("y", "yes"):
            raise InstallError("aborted")
    return ip_range


def parse_public_hosts(text: str) -> str:
    """``--public-hosts``'s comma-separated hostnames, checked and lowercased."""
    hosts = [host.strip().lower() for host in text.split(",") if host.strip()]
    for host in hosts:
        if not HOSTNAME.fullmatch(host):
            raise InstallError(f"--public-hosts: {host}: not a hostname")
    return ",".join(hosts)


def parse_cf_access_team(text: str) -> str:
    """``--cf-access-team``'s Cloudflare Access team domain, normalized to ``https://<host>``."""
    value = text.strip()
    if not value:
        return ""
    scheme, sep, rest = value.partition("://")
    host = (rest if sep else value).removesuffix("/")
    if (sep and scheme.lower() != "https") or not HOSTNAME.fullmatch(host):
        raise InstallError(f"--cf-access-team: {value}: not a Cloudflare Access team domain")
    return f"https://{host.lower()}"


def parse_aud(flag: str, text: str) -> str:
    """A Cloudflare Access AUD tag, checked for whitespace."""
    value = text.strip()
    if not value:
        return ""
    if any(char.isspace() for char in value):
        raise InstallError(f"{flag}: {value}: must not contain whitespace")
    return value


def parse_cf_access_aud(text: str) -> str:
    """``--cf-access-aud``'s Cloudflare Access AUD tag."""
    return parse_aud("--cf-access-aud", text)


def parse_cf_deploy_aud(text: str) -> str:
    """``--cf-deploy-aud``'s AUD tag: the deploy endpoint's Access application's."""
    return parse_aud("--cf-deploy-aud", text)


def parse_client_ids(flag: str, text: str) -> str:
    """Comma-separated service token client IDs."""
    ids = [value.strip() for value in text.split(",") if value.strip()]
    for value in ids:
        if not CLIENT_ID.fullmatch(value):
            raise InstallError(f"{flag}: {value}: not a client ID")
    return ",".join(ids)


def parse_cf_deploy_client_ids(text: str) -> str:
    """``--cf-deploy-client-ids``'s comma-separated service token client IDs."""
    return parse_client_ids("--cf-deploy-client-ids", text)


def parse_cf_rest_api_aud(text: str) -> str:
    """``--cf-rest-api-aud``'s AUD tag: the REST API's Access application's."""
    return parse_aud("--cf-rest-api-aud", text)


def parse_cf_rest_api_client_ids(text: str) -> str:
    """``--cf-rest-api-client-ids``'s comma-separated service token client IDs."""
    return parse_client_ids("--cf-rest-api-client-ids", text)


def parse_cf_token(text: str) -> str:
    token = text.strip()
    if token and not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise InstallError("--cf-api-token: invalid token format")
    return token


def generate_password() -> str:
    """The netadmin user's initial password."""
    return secrets.token_urlsafe(16)


# How each optional setting's flag is checked.
OPTIONAL_PARSERS: dict[str, Callable[[str], str]] = {
    PUBLIC_HOSTS_KEY: parse_public_hosts,
    CF_ACCESS_TEAM_KEY: parse_cf_access_team,
    CF_ACCESS_AUD_KEY: parse_cf_access_aud,
    CF_TOKEN_KEY: parse_cf_token,
    CF_DEPLOY_AUD_KEY: parse_cf_deploy_aud,
    CF_DEPLOY_CLIENTS_KEY: parse_cf_deploy_client_ids,
    CF_REST_API_AUD_KEY: parse_cf_rest_api_aud,
    CF_REST_API_CLIENTS_KEY: parse_cf_rest_api_client_ids,
}


def build_env(
    system: System,
    network: Network,
    *,
    existing: Mapping[str, str] | None,
    reconfigure: bool,
    ip_range: str | None,
    optional: Mapping[str, str | None],
    yes: bool,
    dry_run: bool,
    image: str,
    data_dir: Path,
    upgrade_dir: Path,
) -> dict[str, str]:
    """The env file's values.

    An existing env file is kept, with only the values it's missing filled in, unless ``reconfigure`` is set.
    The image is always the one this run installs, since re-running install.py is the upgrade.
    The netadmin user's initial password is generated on first install only: after that the user exists already.
    The optional settings in ``optional``, by key, are only ever given (None where their flag isn't),
    so they're kept even with ``reconfigure``, unless given again.
    """
    previous = existing or {}
    values = dict(previous) if existing is not None and not reconfigure else {}
    values["NETRECON_IMAGE"] = image
    if existing is None:
        values[PASSWORD_KEY] = generate_password()
    elif PASSWORD_KEY in previous:
        values[PASSWORD_KEY] = previous[PASSWORD_KEY]
    for key in ENV_KEYS:
        if key in values:
            continue
        match key:
            case "NETRECON_DATA_DIR":
                values[key] = str(data_dir)
            case "NETRECON_UPGRADE_DIR":
                values[key] = str(upgrade_dir)
            case "NETRECON_TIME_ZONE":
                zone = system.time_zone()
                if zone is None:
                    system.warn("can't determine the host's time zone; using UTC")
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
            case "NETRECON_HOST_IPS":
                values[key] = ",".join(str(ip) for ip in network.host_addresses)
            case _:
                raise AssertionError(key)
    for key in OPTIONAL_KEYS:
        given = optional.get(key)
        setting = previous.get(key, "") if given is None else OPTIONAL_PARSERS[key](given)
        values.pop(key, None)
        if setting:
            values[key] = setting
    return values


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="Install or upgrade netrecon on this host, or with --uninstall remove it.",
        # A release's install.py gets the same arguments, less --image and --build (without_image_flags).
        allow_abbrev=False,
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
    parser.add_argument(
        "--public-hosts",
        metavar="HOSTS",
        help="comma-separated hostnames an HTTPS proxy also serves the UI at, kept until given again ('' for none)",
    )
    parser.add_argument(
        "--cf-access-team",
        metavar="DOMAIN",
        help=(
            "Cloudflare Access team domain (e.g. https://example.cloudflareaccess.com), "
            "kept until given again ('' for none)"
        ),
    )
    parser.add_argument(
        "--cf-access-aud",
        metavar="AUD",
        help="Cloudflare Access application AUD tag, kept until given again ('' for none)",
    )
    parser.add_argument("--cf-api-token", help="read-only Cloudflare token for Health, kept on upgrade ('' to clear)")
    parser.add_argument(
        "--cf-deploy-aud",
        metavar="AUD",
        help="AUD tag of the deploy endpoint's Access application, kept until given again ('' for none)",
    )
    parser.add_argument(
        "--cf-deploy-client-ids",
        metavar="IDS",
        help="comma-separated service token client IDs CI deploys with, kept until given again ('' for none)",
    )
    parser.add_argument(
        "--cf-rest-api-aud",
        metavar="AUD",
        help="AUD tag of the REST API's Access application, kept until given again ('' for none)",
    )
    parser.add_argument(
        "--cf-rest-api-client-ids",
        metavar="IDS",
        help="comma-separated service token client IDs that read the REST API, kept until given again ('' for none)",
    )
    image = parser.add_mutually_exclusive_group()
    image.add_argument(
        "--image",
        help=(
            f"the image to run, tagged sha-<commit> or local-<commit>, with its release's scripts "
            f"(default: {IMAGE_REPOSITORY}:sha-<this release's or checkout's commit>)"
        ),
    )
    image.add_argument(
        "--build",
        action="store_true",
        help=f"build the image from the checkout, as {LOCAL_IMAGE_REPOSITORY}:local-<commit>, instead of pulling it",
    )
    # Passed on with --image by a checkout that built the image, since a rebuilt image keeps its tag.
    parser.add_argument("--restart", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--check",
        action="store_true",
        help="check the installed stack's health, and change nothing (exits 1 if a check doesn't pass)",
    )
    parser.add_argument(
        "--wait",
        type=int,
        default=CHECK_WAIT,
        metavar="SECONDS",
        help=f"with --check, how long to wait for checks that need the stack to run a while (default: {CHECK_WAIT})",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="stop and remove the service, /opt/netrecon (with its releases) and /usr/local/sbin/netrecon-upgrade",
    )
    parser.add_argument(
        "--purge",
        action="store_true",
        help="with --uninstall, also delete the settings and the database (/etc/opt/netrecon and /var/opt/netrecon)",
    )
    parser.add_argument("--env-file", type=Path, help=f"the env file (default: {ENV_FILE})")
    return parser.parse_args(argv)


@dataclasses.dataclass(frozen=True)
class Settings:
    """What a run works out before it changes anything."""

    values: dict[str, str]
    first_install: bool
    commit: str


@dataclasses.dataclass(frozen=True)
class ImageChoice:
    """The image a run installs, and the commit its tag names."""

    image: str
    commit: str


def release_commit(paths: Paths, source: Path) -> str | None:
    """The commit of the release ``source`` is, or None if it's not under ``paths``' releases (such as a checkout)."""
    if source.parent == paths.releases_dir.resolve() and IMAGE_TAG.fullmatch(f"sha-{source.name}"):
        return source.name
    return None


def choose_image(args: argparse.Namespace, system: System, paths: Paths) -> ImageChoice:
    """The image ``--image`` names, else the one ``--build`` builds, else this release's or checkout's."""
    if args.image:
        commit = image_commit(args.image)
        if commit is None:
            raise InstallError(f"--image: {args.image}: tag must be sha-<commit> or local-<commit>")
        return ImageChoice(args.image, commit)
    own = release_commit(paths, REPO_DIR)
    if args.build:
        if own is not None:
            raise InstallError("--build needs a checkout")
        commit = head_commit(system, REPO_DIR)
        return ImageChoice(f"{LOCAL_IMAGE_REPOSITORY}:local-{commit}", commit)
    commit = own or head_commit(system, REPO_DIR)
    return ImageChoice(f"{IMAGE_REPOSITORY}:sha-{commit}", commit)


def settle(args: argparse.Namespace, system: System, paths: Paths, env_file: Path, choice: ImageChoice) -> Settings:
    """Check the arguments and the host, and work out the env file's values."""
    existing = system.read_env_file(env_file)
    overridden = [flag for flag in ("interface", "gateway", "ipv6_prefix") if getattr(args, flag)]
    if existing is not None and "NETRECON_LAN_IP_RANGE" in existing and args.ip_range:
        overridden.append("ip_range")
    if existing is not None and not args.reconfigure and overridden:
        flags = ", ".join("--" + flag.replace("_", "-") for flag in overridden)
        raise InstallError(f"{env_file} exists; {flags} require --reconfigure")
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
    values = build_env(
        system,
        network,
        existing=existing,
        reconfigure=args.reconfigure,
        ip_range=args.ip_range,
        optional={
            PUBLIC_HOSTS_KEY: args.public_hosts,
            CF_ACCESS_TEAM_KEY: args.cf_access_team,
            CF_ACCESS_AUD_KEY: args.cf_access_aud,
            CF_TOKEN_KEY: args.cf_api_token,
            CF_DEPLOY_AUD_KEY: args.cf_deploy_aud,
            CF_DEPLOY_CLIENTS_KEY: args.cf_deploy_client_ids,
            CF_REST_API_AUD_KEY: args.cf_rest_api_aud,
            CF_REST_API_CLIENTS_KEY: args.cf_rest_api_client_ids,
        },
        yes=args.yes,
        dry_run=args.dry_run,
        image=choice.image,
        data_dir=paths.data_dir,
        upgrade_dir=paths.upgrade_dir,
    )
    return Settings(values=values, first_install=existing is None, commit=choice.commit)


def find_docker(system: System) -> str:
    """The docker command's full path, for the systemd unit."""
    docker = system.which("docker")
    if docker is None:
        raise InstallError("docker: command not found")
    return docker


def get_image(system: System, docker: str, image: str, *, build: bool, commit: str) -> None:
    """Build the image from the checkout, or pull it unless it's here already (its tag names one commit)."""
    if build:
        # Plain `docker build` silently falls back to the deprecated legacy builder without the buildx plugin,
        # which Ubuntu packages separately.
        if not system.succeeds([docker, "buildx", "version"]):
            raise InstallError("docker buildx not found; install docker-buildx")
        system.say(f"Building {image} from {REPO_DIR}")
        system.run(
            [
                docker,
                "buildx",
                "build",
                "--load",
                "--build-arg",
                f"NETRECON_COMMIT_ID={commit}",
                "-t",
                image,
                str(REPO_DIR),
            ],
            timeout=3600,
            show_output=True,
        )
        return
    if system.succeeds([docker, "image", "inspect", image]):
        return
    system.say(f"Pulling {image}")
    try:
        system.run([docker, "pull", image], timeout=1800, show_output=True)
    except InstallError as error:
        raise InstallError(f"{error}\nIf CI hasn't published this commit's image yet, use --build") from None


def prune_images(system: System, docker: str, current: str) -> set[str]:
    """Remove netrecon's images other than the newest few, never the one in use; returns the kept ones' commits."""
    images = parse_images(system.run([docker, "image", "ls", "--format", "{{json .}}"]))
    removed = set()
    for reference in images_to_prune(images, current):
        try:
            system.run([docker, "image", "rm", reference])
        except InstallError as error:
            system.warn(f"can't remove old image {reference}: {error}")
        else:
            system.say(f"Removed old image {reference}")
            removed.add(reference)
    references = [image.reference for image in images if is_netrecon_image(image.reference)]
    kept = {image_commit(reference) for reference in [*references, current] if reference not in removed}
    return {commit for commit in kept if commit is not None}


def extract_release(system: System, docker: str, choice: ImageChoice, paths: Paths) -> Path:
    """Copy the image's host files into a root-owned ``releases/<commit>``, replacing any copy there; returns it."""
    release = paths.releases_dir / choice.commit
    temporary = paths.releases_dir / f".{choice.commit}.tmp"
    no_installer = f"{choice.image.rpartition(':')[2]}: image has no installer; install it from a checkout"
    system.make_dir(paths.compose_dir, 0o755)
    system.make_dir(paths.releases_dir, 0o755)
    system.remove(temporary)
    system.make_dir(temporary, 0o755)
    container = system.run([docker, "create", choice.image]).strip()
    try:
        system.run([docker, "cp", f"{container}:{IMAGE_HOST_DIR}/.", str(temporary)])
    except InstallError:
        raise InstallError(no_installer) from None
    finally:
        try:
            system.run([docker, "rm", "--volumes", container])
        except InstallError as error:
            system.warn(f"can't remove container {container}: {error}")
    if not all(system.exists(temporary / name) for name in ("install/install.py", "compose/compose.yaml")):
        raise InstallError(no_installer)
    system.own_tree(temporary)
    system.remove(release)
    system.rename(temporary, release)
    return release


def without_image_flags(argv: Sequence[str]) -> list[str]:
    """``argv`` less ``--image``, ``--build`` and ``--restart``, which a release's install.py gets in another form."""
    kept: list[str] = []
    skip = False
    for arg in argv:
        if skip:
            skip = False
        elif arg == "--image":
            skip = True
        elif arg not in ("--build", "--restart") and not arg.startswith("--image="):
            kept.append(arg)
    return kept


def hand_off(args: argparse.Namespace, argv: Sequence[str], system: System, paths: Paths, choice: ImageChoice) -> int:
    """Get the image, copy its release out, and run the release's install.py with the same arguments."""
    preflight(system)
    docker = find_docker(system)
    system.phase("release")
    get_image(system, docker, choice.image, build=args.build, commit=choice.commit)
    release = extract_release(system, docker, choice, paths)
    script = release / "install" / "install.py"
    system.say(f"Running {script}")
    forwarded = [*without_image_flags(argv), f"--image={choice.image}", *(["--restart"] if args.build else [])]
    return system.run_installer(script, forwarded)


def prune_releases(system: System, paths: Paths, keep: set[str]) -> None:
    """Remove the releases whose images were pruned, and any left half-copied."""
    for entry in system.list_dir(paths.releases_dir):
        if entry.name not in keep and system.remove(entry):
            system.say(f"Removed old release {entry.name}")


def set_up_upgrades(system: System, paths: Paths, upgrade_dir: Path) -> bool:
    """Point ``current`` at this release and write netrecon-upgrade and its units to run it.

    Returns whether the path unit changed.
    """
    system.make_dir(upgrade_dir, 0o755)
    request_file = upgrade_dir / "request"
    system.ensure_file(request_file, 0o660, owner=(APP_UID, APP_GID))
    system.link(paths.current, REPO_DIR)
    system.run(
        [
            sys.executable,
            str(paths.current / "install" / "upgrade.py"),
            "--init-status",
            "--upgrade-dir",
            str(upgrade_dir),
        ]
    )
    system.write_file(paths.upgrade_script, render_upgrade_script(paths.current), 0o755)
    system.write_file(
        paths.upgrade_unit_file,
        render_upgrade_service(upgrade_dir, paths.upgrade_script, paths.current),
        0o644,
    )
    return system.write_file(paths.upgrade_path_file, render_upgrade_path(request_file), 0o644)


def install(args: argparse.Namespace, system: System, paths: Paths, env_file: Path, settings: Settings) -> None:
    """Write the files, get the image and (re)start the service."""
    values = settings.values
    compose = system.read_text(REPO_DIR / "compose" / "compose.yaml")
    if compose is None:
        raise InstallError(f"{REPO_DIR / 'compose' / 'compose.yaml'} not found")
    missing = sorted(required_variables(compose) - set(values))
    if missing:
        raise InstallError(f"compose.yaml requires variables install.py doesn't set: {', '.join(missing)}")
    docker = find_docker(system)
    image = values["NETRECON_IMAGE"]
    # First, so a failed pull leaves the host as it was.
    system.phase("image")
    get_image(system, docker, image, build=False, commit=settings.commit)

    system.phase("setup")
    system.make_dir(paths.compose_dir, 0o755)
    changed = system.write_file(paths.compose_file, compose, 0o644)
    system.make_dir(env_file.parent, 0o755)
    # Only root reads it: it has the netadmin user's initial password.
    changed |= system.write_file(env_file, render_env_file(values), 0o600)
    data_dir = Path(values["NETRECON_DATA_DIR"])
    for directory in (data_dir, data_dir / "backups"):
        system.make_dir(directory, 0o2770, owner=(APP_UID, APP_GID))
    # Databases created before the group could write them (PR #40) are 0640.
    for suffix in ("", "-wal", "-shm"):
        database_file = data_dir / f"{DATABASE_NAME}{suffix}"
        if system.chmod_if_exists(database_file, 0o660):
            system.say(f"Set mode 0660 on {database_file}")
    changed |= system.write_file(paths.unit_file, render_unit(docker, paths, env_file), 0o644)
    upgrade_path_changed = set_up_upgrades(system, paths, Path(values["NETRECON_UPGRADE_DIR"]))
    system.run(["systemctl", "daemon-reload"])
    system.run(["systemctl", "enable", "--quiet", SERVICE])
    upgrade_path_active = system.succeeds(["systemctl", "is-active", "--quiet", UPGRADE_PATH])
    system.run(["systemctl", "enable", "--now", "--quiet", UPGRADE_PATH])
    if upgrade_path_changed and upgrade_path_active:
        system.run(["systemctl", "restart", UPGRADE_PATH])
    running = system.succeeds(["systemctl", "is-active", "--quiet", SERVICE])
    if running and not (changed or args.restart):
        system.say(f"{SERVICE} is already running and up to date")
    else:
        action = "restart" if running else "start"
        system.say(f"{'Restarting' if running else 'Starting'} {SERVICE} ({image})")
        system.phase("restart")
        try:
            system.run(["systemctl", action, SERVICE], timeout=1800)
        except InstallError as error:
            raise InstallError(f"{error}\nSee: journalctl -u {SERVICE}") from None
    system.phase("prune")
    kept = prune_images(system, docker, image)
    prune_releases(system, paths, kept | {settings.commit})

    system.say(f"Web UI: http://127.0.0.1:{values['NETRECON_WEB_PORT']}/ (on this host)")
    for host in filter(None, values.get(PUBLIC_HOSTS_KEY, "").split(",")):
        system.say(f"Web UI: https://{host}/")
    system.say(f"Health check: sudo {paths.current / 'install' / 'install.py'} --check")
    if settings.first_install and PASSWORD_KEY in values:
        system.say(f"Admin user: netadmin\nInitial password: {values[PASSWORD_KEY]}\nChange it after logging in.")


def confirm(system: System, question: str, *, yes: bool, flag: str) -> None:
    """Ask a yes/no question unless ``yes``, stopping the install unless the answer's yes."""
    if yes:
        return
    if not system.interactive():
        raise InstallError(f"no terminal to prompt on; use --yes to confirm {flag}")
    if system.ask(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
        raise InstallError("aborted")


def uninstall(args: argparse.Namespace, system: System, paths: Paths, env_file: Path) -> None:
    """Stop and remove the service, Compose file and netrecon-upgrade; with ``--purge``, settings and data too."""
    values = system.read_env_file(env_file) or {}
    if args.purge:
        confirm(
            system,
            f"Delete the settings and database ({paths.config_dir}, {paths.state_dir})?",
            yes=args.yes,
            flag="--purge",
        )
    reload_systemd = False
    if system.exists(paths.upgrade_path_file):
        system.say(f"Stopping and disabling {UPGRADE_PATH}")
        system.run(["systemctl", "disable", "--now", "--quiet", UPGRADE_PATH], timeout=600)
        system.remove(paths.upgrade_path_file)
        reload_systemd = True
    if system.exists(paths.upgrade_unit_file):
        system.run(["systemctl", "stop", "--quiet", UPGRADE_SERVICE], timeout=600)
        system.remove(paths.upgrade_unit_file)
        reload_systemd = True
    if system.exists(paths.unit_file):
        system.say(f"Stopping and disabling {SERVICE}")
        system.run(["systemctl", "disable", "--now", "--quiet", SERVICE], timeout=600)
        system.remove(paths.unit_file)
        reload_systemd = True
    elif system.exists(paths.compose_file) and system.exists(env_file):
        system.run([*compose_command(find_docker(system), paths, env_file), "down"], timeout=600)
    if reload_systemd:
        system.run(["systemctl", "daemon-reload"])
    for path in (
        paths.compose_dir,
        paths.upgrade_script,
        *((env_file, paths.config_dir, paths.state_dir) if args.purge else ()),
    ):
        if system.remove(path):
            system.say(f"Removed {path}")
    for key in ("NETRECON_DATA_DIR", "NETRECON_UPGRADE_DIR"):
        directory = values.get(key)
        if (
            args.purge
            and directory
            and not Path(directory).is_relative_to(paths.state_dir)
            and system.exists(Path(directory))
        ):
            system.warn(f"not removing {directory} (outside {paths.state_dir})")
    if not args.purge:
        system.say(f"Kept {paths.config_dir} and {paths.state_dir} (use --purge to remove them)")
    system.say("Kept the Docker images")


# --- Health check (--check) ---------------------------------------------------------------------------------------

# How long --check waits, by default, for checks that are pending because the stack has only just started.
CHECK_WAIT = 300
# Between rounds, which take a second or two themselves (several `docker compose exec` calls).
CHECK_POLL = 1
# The statuses, as the app's healthcheck command reports them too.
OK, WARNING, PENDING, FAILED = "ok", "warning", "pending", "failed"


@dataclasses.dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str


def parse_compose_ps(text: str) -> dict[str, dict[str, Any]]:
    """``docker compose ps --format json``'s containers by service: one object per line, or (before Compose
    2.21) a list."""
    text = text.strip()
    if text.startswith("["):
        containers = json.loads(text)
    else:
        containers = [json.loads(line) for line in text.splitlines() if line.strip()]
    return {container["Service"]: container for container in containers}


def check_containers(containers: Mapping[str, Mapping[str, Any]]) -> CheckResult:
    """migrate has exited with status 0, web is running and healthy, and the collector is running."""
    problems: list[str] = []
    waiting: list[str] = []
    migrate = containers.get("migrate")
    if migrate is None:
        problems.append("migrate missing")
    elif migrate.get("State") == "running":
        waiting.append("migrate running")
    elif migrate.get("State") != "exited" or migrate.get("ExitCode") != 0:
        problems.append(f"migrate {migrate.get('State')} (exit status {migrate.get('ExitCode')})")
    for service in ("web", "collector"):
        container = containers.get(service)
        if container is None:
            problems.append(f"{service} missing")
        elif container.get("State") != "running":
            problems.append(f"{service} {container.get('State')}")
        elif service == "web" and container.get("Health") == "starting":
            waiting.append("web starting")
        elif service == "web" and container.get("Health") != "healthy":
            problems.append(f"web {container.get('Health') or 'has no health status'}")
    if problems:
        return CheckResult("Containers", FAILED, "; ".join(problems))
    if waiting:
        return CheckResult("Containers", PENDING, "; ".join(waiting))
    return CheckResult("Containers", OK, "migrate exited 0, web healthy, collector running")


def check_collector_addresses(text: str, values: Mapping[str, str]) -> CheckResult:
    """The collector's LAN interface (``ip -j addr`` in its container) has the MAC and IPv6 address from the
    env file, and an IPv4 address in its range."""
    name = "Collector addresses"
    mac = values.get("NETRECON_LAN_MAC", "").lower()
    ip6 = ipaddress.IPv6Address(values["NETRECON_LAN_IP6"])
    ip_range = ipaddress.IPv4Network(values["NETRECON_LAN_IP_RANGE"], strict=False)
    link = next((link for link in json.loads(text) if str(link.get("address", "")).lower() == mac), None)
    if link is None:
        return CheckResult(name, FAILED, f"no interface with MAC {mac}")
    addresses = {ipaddress.ip_address(info["local"]) for info in link.get("addr_info", []) if "local" in info}
    problems = []
    if ip6 not in addresses:
        problems.append(f"missing IPv6 address {ip6}")
    if not any(isinstance(address, ipaddress.IPv4Address) and address in ip_range for address in addresses):
        problems.append(f"no IPv4 address in {ip_range}")
    if problems:
        return CheckResult(name, FAILED, f"{link.get('ifname')}: " + "; ".join(problems))
    return CheckResult(name, OK, f"{link.get('ifname')}: MAC, IPv6 address and IPv4 range match the env file")


def listening_hosts(text: str, port: int) -> list[str]:
    """The local addresses that listen on TCP ``port``, from ``ss -Hltn``."""
    hosts = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        host, _, listen_port = fields[3].rpartition(":")
        if listen_port == str(port):
            hosts.append(host.strip("[]").partition("%")[0])
    return hosts


def check_web_port(hosts: Sequence[str], port: int) -> CheckResult:
    """Nothing listens on the web port except on a loopback address, so other machines can't reach the UI."""
    name = "Web port"
    exposed = []
    for host in hosts:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            exposed.append(host)
    if exposed:
        return CheckResult(name, FAILED, f"port {port} listening on non-loopback {', '.join(exposed)}")
    return CheckResult(name, OK, f"port {port} listening on loopback only")


def check_web(status: int, body: str, url: str) -> CheckResult:
    """The web UI's /healthz/ answers through the published port."""
    if status == 200:
        return CheckResult("Web UI", OK, f"{url}: 200 OK")
    if status == 0:
        return CheckResult("Web UI", FAILED, f"{url}: {body}")
    return CheckResult("Web UI", FAILED, f"{url}: HTTP {status}: {body.strip()[:200]}")


LOG_PROBLEM = re.compile(r"^(?:ERROR|CRITICAL) |^Traceback ")


def check_log(text: str) -> CheckResult:
    """The collector has logged no errors or tracebacks since it started."""
    problems = [line for line in text.splitlines() if LOG_PROBLEM.search(line)]
    if problems:
        return CheckResult("Collector log", FAILED, f"{len(problems)} errors since start; first: {problems[0]}")
    return CheckResult("Collector log", OK, "no errors since start")


def parse_app_checks(text: str) -> list[CheckResult]:
    """The web container's ``manage.py healthcheck --json``."""
    return [CheckResult(item["name"], item["status"], item["detail"]) for item in json.loads(text)]


def health_checks(system: System, paths: Paths, env_file: Path, values: Mapping[str, str]) -> list[CheckResult]:
    """One round of every check, from the host and (through ``docker compose exec``) inside the containers."""
    docker = find_docker(system)
    compose = compose_command(docker, paths, env_file)
    results = []
    active = system.succeeds(["systemctl", "is-active", "--quiet", SERVICE])
    results.append(CheckResult("Service", OK if active else FAILED, "active" if active else "not active"))

    try:
        containers = parse_compose_ps(system.run([*compose, "ps", "--all", "--format", "json"]))
    except (InstallError, ValueError, KeyError) as error:
        containers = {}
        results.append(CheckResult("Containers", FAILED, f"docker compose ps failed: {error}"))
    else:
        results.append(check_containers(containers))
    running = {service for service, container in containers.items() if container.get("State") == "running"}

    if "collector" in running:
        try:
            results.append(
                check_collector_addresses(system.run([*compose, "exec", "-T", "collector", "ip", "-j", "addr"]), values)
            )
        except (InstallError, ValueError, KeyError) as error:
            results.append(CheckResult("Collector addresses", FAILED, f"ip addr failed: {error}"))
        try:
            started = system.run(
                [docker, "inspect", "--format", "{{.State.StartedAt}}", containers["collector"]["Name"]]
            ).strip()
            log = system.run([*compose, "logs", "--no-color", "--no-log-prefix", "--since", started, "collector"])
        except (InstallError, KeyError) as error:
            results.append(CheckResult("Collector log", FAILED, f"docker compose logs failed: {error}"))
        else:
            results.append(check_log(log))

    port = int(values.get("NETRECON_WEB_PORT", WEB_PORT))
    try:
        results.append(check_web_port(listening_hosts(system.run(["ss", "-Hltn"]), port), port))
    except InstallError as error:
        results.append(CheckResult("Web port", FAILED, f"ss failed: {error}"))
    url = f"http://127.0.0.1:{port}/healthz/"
    web = check_web(*system.http_get(url), url)
    if web.status == FAILED and "web" in running and containers["web"].get("Health") == "starting":
        # Gunicorn isn't answering yet after a (re)start: wait for it, as Docker's own healthcheck does.
        web = dataclasses.replace(web, status=PENDING)
    results.append(web)

    if "web" in running:
        try:
            output = system.run(
                [
                    *compose,
                    "exec",
                    "-T",
                    # Cloudflare drift is for the Health page: it mustn't fail an install or upgrade.
                    "-e",
                    "NETRECON_HEALTHCHECK_SKIP_CLOUDFLARE=1",
                    "web",
                    "python",
                    "manage.py",
                    "healthcheck",
                    "--json",
                ]
            )
            results += parse_app_checks(output)
        except (InstallError, ValueError, KeyError) as error:
            results.append(CheckResult("App checks", FAILED, f"manage.py healthcheck failed: {error}"))
    return results


def check(args: argparse.Namespace, system: System, paths: Paths, env_file: Path) -> None:
    """Run the health checks, waiting up to ``args.wait`` seconds for pending ones, and print the results."""
    values = system.read_env_file(env_file)
    if values is None:
        raise InstallError(f"not installed ({env_file} not found)")
    deadline = system.now() + args.wait
    last = ""
    while True:
        results = health_checks(system, paths, env_file, values)
        statuses = {result.status for result in results}
        if PENDING not in statuses or FAILED in statuses or system.now() >= deadline:
            break
        waiting = "; ".join(f"{result.name} ({result.detail})" for result in results if result.status == PENDING)
        if waiting != last:
            system.say(f"Waiting: {waiting}")
            last = waiting
        system.sleep(CHECK_POLL)
    for result in results:
        system.say(f"{result.status.upper():8} {result.name}: {result.detail}")
    bad = [result for result in results if result.status not in (OK, WARNING)]
    if bad:
        raise InstallError(f"{len(bad)} of {len(results)} checks failed")
    warnings = sum(result.status == WARNING for result in results)
    if warnings:
        system.say(f"{len(results) - warnings} of {len(results)} checks passed, {warnings} with warnings")
    else:
        system.say(f"All {len(results)} checks passed")


def head_commit(system: System, repo_dir: Path) -> str:
    """Return the checkout's HEAD commit.

    As root without sudo (an upgrade service from before releases, running this from its checkout), git's
    ownership check rejects a checkout owned by another user, so trust this one for this command only rather
    than changing anyone's git config.
    """
    return system.run(["git", "-c", f"safe.directory={repo_dir}", "-C", str(repo_dir), "rev-parse", "HEAD"]).strip()


def run(args: argparse.Namespace, argv: Sequence[str], system: System, paths: Paths) -> int:
    """Do what the arguments ask, returning the exit status."""
    env_file = args.env_file or paths.env_file
    if args.purge and not args.uninstall:
        raise InstallError("--purge requires --uninstall")
    if args.uninstall and args.dry_run:
        raise InstallError("--dry-run can't be used with --uninstall")
    if args.check and (args.uninstall or args.dry_run):
        raise InstallError("--check can't be used with --uninstall or --dry-run")
    if not args.dry_run and not system.is_root():
        raise InstallError("must be run as root (use sudo)")
    if args.uninstall:
        uninstall(args, system, paths, env_file)
        return 0
    if args.check:
        check(args, system, paths, env_file)
        return 0
    choice = choose_image(args, system, paths)
    if not args.dry_run and release_commit(paths, REPO_DIR) != choice.commit:
        # Only a release installs, so that what's installed never depends on a checkout.
        return hand_off(args, argv, system, paths, choice)
    settings = settle(args, system, paths, env_file, choice)
    if args.dry_run:
        system.say(f"# Would write {env_file}:")
        values = dict(settings.values)
        if CF_TOKEN_KEY in values:
            values[CF_TOKEN_KEY] = "<redacted>"
        system.say(render_env_file(values).removesuffix("\n"))
        return 0
    install(args, system, paths, env_file, settings)
    return 0


def main(argv: Sequence[str] | None = None, system: System | None = None, paths: Paths | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else list(argv)
    args = parse_args(arguments)
    try:
        return run(args, arguments, system or System(), paths or Paths())
    except InstallError as error:
        print(f"install.py: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
