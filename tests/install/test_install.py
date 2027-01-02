"""Tests for install/install.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import datetime
import io
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import override
from unittest import mock

import pytest

from install import install
from tests.fixtures import read_fixture

MAC = "02:00:5e:00:00:01"
ROUTES = read_fixture("install_route_default.json")
ETHERNET = read_fixture("install_addr_ethernet.json")
WIFI = read_fixture("install_addr_wifi.json")
NO_IPV6 = read_fixture("install_addr_no_ipv6.json")
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OLDER = "fedcba9876543210fedcba9876543210fedcba98"
REPO = Path(__file__).resolve().parents[2]


class FakeSystem(install.System):
    """A host with canned ``ip -j`` output, answers to prompts, and ARP replies."""

    def __init__(
        self,
        *,
        routes: str = ROUTES,
        links: dict[str, str] | None = None,
        wireless: Sequence[str] = ("wlan0",),
        answers: Sequence[str] = (),
        interactive: bool = True,
        arp: dict[ipaddress.IPv4Address, str] | None = None,
        arp_error: Exception | None = None,
        env_file: str | None = None,
        time_zone: str | None = "Etc/UTC",
        failing: Sequence[str] = (),
        files: bool = False,
        root: bool = True,
        active: bool = False,
        local_images: Sequence[str] = (),
        images: str = "",
        buildx: bool = True,
        no_installer: bool = False,
        installer_rc: int = 0,
    ) -> None:
        self.buildx = buildx
        self.no_installer = no_installer
        self.installer_rc = installer_rc
        self.installer_calls: list[tuple[Path, list[str]]] = []
        self.routes = routes
        self.links = {"eth0": ETHERNET, "wlan0": WIFI} if links is None else links
        self.wireless = set(wireless)
        self.answers = list(answers)
        self.prompts: list[str] = []
        self._interactive = interactive
        self.arp = arp or {}
        self.arp_error = arp_error
        self.probed: list[ipaddress.IPv4Address] = []
        self.env_file = env_file
        self._time_zone = time_zone
        self.failing = set(failing)
        self.warnings: list[str] = []
        self.files = files
        self.root = root
        self.active = active
        self.local_images = set(local_images)
        self.images = images
        self.commands: list[str] = []
        self.chowned: list[tuple[Path, int, int]] = []

    @override
    def run(self, args: Sequence[str], *, timeout: float = 60, show_output: bool = False) -> str:
        command = " ".join(args).removeprefix("/usr/bin/")
        self.commands.append(command)
        if any(command.startswith(prefix) for prefix in self.failing):
            raise install.InstallError(f"`{command}` failed")
        match command.split():
            case ["systemctl", *_]:
                return ""
            case ["docker", "image", "ls", *_]:
                return self.images
            case ["docker", "image", "rm", *_] | ["docker", "pull", *_] | ["docker", "buildx", "build", *_]:
                return ""
            case ["docker", "create", _]:
                return "c0ffee\n"
            case ["docker", "cp", "c0ffee:/app/host/.", destination]:
                if self.no_installer:
                    raise install.InstallError("`docker cp` failed: Could not find the file /app/host")
                # As the Dockerfile copies them into the image.
                shutil.copytree(
                    REPO / "install", Path(destination, "install"), ignore=shutil.ignore_patterns("__pycache__")
                )
                Path(destination, "compose").mkdir()
                shutil.copy(REPO / "compose" / "compose.yaml", Path(destination, "compose"))
                return ""
            case ["docker", "rm", "--volumes", "c0ffee"]:
                return ""
            case ["docker", *_]:
                return "29.1.3\n"
            case ["ip", "-j", "route", "show", "default"]:
                return self.routes
            case ["ip", "-j", "addr", "show", "dev", interface]:
                if interface not in self.links:
                    raise install.InstallError(f'Device "{interface}" does not exist.')
                return self.links[interface]
            case ["git", "-c", _, "-C", _, "rev-parse", "HEAD"]:
                return COMMIT + "\n"
            case [_, script, "--init-status", "--upgrade-dir", _] if script.endswith("upgrade.py"):
                return ""
            case _:
                raise AssertionError(command)

    @override
    def run_installer(self, script: Path, args: Sequence[str]) -> int:
        self.installer_calls.append((script, list(args)))
        return self.installer_rc

    @override
    def is_wireless(self, interface: str) -> bool:
        return interface in self.wireless

    @override
    def time_zone(self) -> str | None:
        return self._time_zone

    @override
    def read_env_file(self, path: Path) -> dict[str, str] | None:
        if self.files:
            return super().read_env_file(path)
        return None if self.env_file is None else install.parse_env_file(self.env_file)

    @override
    def succeeds(self, args: Sequence[str]) -> bool:
        command = " ".join(args).removeprefix("/usr/bin/")
        self.commands.append(command)
        match command.split():
            case ["systemctl", "is-active", *_]:
                return self.active
            case ["docker", "image", "inspect", image]:
                return image in self.local_images
            case ["docker", "buildx", "version"]:
                return self.buildx
            case _:
                raise AssertionError(command)

    @override
    def which(self, command: str) -> str | None:
        return f"/usr/bin/{command}"

    @override
    def is_root(self) -> bool:
        return self.root

    @override
    def chown(self, path: Path, uid: int, gid: int) -> None:
        self.chowned.append((path, uid, gid))

    @override
    def arp_probe(
        self,
        interface: str,
        source_mac: str,
        source_ip: ipaddress.IPv4Address,
        targets: Sequence[ipaddress.IPv4Address],
    ) -> dict[ipaddress.IPv4Address, str]:
        assert (interface, source_mac, source_ip) == ("eth0", MAC, ipaddress.IPv4Address("192.0.2.10"))
        if self.arp_error is not None:
            raise self.arp_error
        self.probed.extend(targets)
        return {ip: mac for ip, mac in self.arp.items() if ip in targets}

    @override
    def interactive(self) -> bool:
        return self._interactive

    @override
    def ask(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0)

    @override
    def warn(self, message: str) -> None:
        self.warnings.append(message)


def dry_run(system: FakeSystem, *args: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = install.main(["--dry-run", *args], system)
    return status, stdout.getvalue(), stderr.getvalue()


def env_values(stdout: str) -> dict[str, str]:
    return install.parse_env_file(stdout)


# --- Parsing ------------------------------------------------------------------------------------------------------


def test_parse_routes() -> None:
    assert install.parse_routes(ROUTES) == [
        install.Route("eth0", ipaddress.IPv4Address("192.0.2.1"), 100),
        install.Route("wlan0", ipaddress.IPv4Address("198.51.100.1"), 600),
    ]
    assert install.parse_routes("") == []
    assert install.parse_routes('[{"dst": "default", "dev": "ppp0"}, {"dst": "192.0.2.0/24", "dev": "eth0"}]') == [
        install.Route("ppp0", None, 0)
    ]


def test_choose_route() -> None:
    routes = install.parse_routes(ROUTES)
    assert install.choose_route(list(reversed(routes)), None) == routes[0]
    assert install.choose_route(routes, "wlan0") == routes[1]
    assert install.choose_route(routes, "eth1") is None


def test_parse_link() -> None:
    link = install.parse_link(ETHERNET)
    assert (link.name, link.link_type, link.mac) == ("eth0", "ether", MAC)
    assert [str(address.interface) for address in link.addresses] == [
        "192.0.2.10/24",
        "fd00:db8:1::10/64",
        "2001:db8:0:1:3c4d:5e6f:7a8b:9c0d/64",
        "2001:db8:0:1:0:5eff:fe00:1/64",
        "fe80::5eff:fe00:1/64",
    ]
    assert [address.temporary for address in link.addresses] == [False, False, True, False, False]


def test_parse_link_needs_one_interface() -> None:
    with pytest.raises(install.InstallError, match="got 0"):
        install.parse_link("[]")


def test_detect_network_ethernet() -> None:
    network = install.detect_network(install.parse_link(ETHERNET), install.parse_routes(ROUTES)[0], install.Overrides())
    assert network.interface == "eth0"
    assert network.mac == MAC
    assert network.subnet == ipaddress.IPv4Network("192.0.2.0/24")
    assert network.gateway == ipaddress.IPv4Address("192.0.2.1")
    assert network.host_ip == ipaddress.IPv4Address("192.0.2.10")
    # The stable SLAAC address's prefix, not the ULA's, though SLAAC addresses are all `dynamic`.
    assert network.subnet6 == ipaddress.IPv6Network("2001:db8:0:1::/64")
    assert ipaddress.IPv6Address("2001:db8:0:1:0:5eff:fe00:1") in network.host_ip6s


def test_detect_network_prefers_the_gateways_subnet() -> None:
    link = install.parse_link(ETHERNET)
    second = install.Address(ipaddress.IPv4Interface("198.51.100.5/24"), "global", False, False, False)
    link = install.Link(link.name, link.link_type, link.mac, (second, *link.addresses))
    network = install.detect_network(link, install.parse_routes(ROUTES)[0], install.Overrides())
    assert network.subnet == ipaddress.IPv4Network("192.0.2.0/24")
    # With no gateway to go by, the first one.
    overrides = install.Overrides(gateway=ipaddress.IPv4Address("192.0.2.1"))
    assert install.detect_network(link, None, overrides).host_ip == ipaddress.IPv4Address("192.0.2.10")


def test_detect_network_ula_only() -> None:
    link = install.parse_link(ETHERNET)
    ula = tuple(address for address in link.addresses if not str(address.interface).startswith("2001:"))
    network = install.detect_network(
        install.Link(link.name, link.link_type, link.mac, ula),
        None,
        install.Overrides(gateway=ipaddress.IPv4Address("192.0.2.1")),
    )
    assert network.subnet6 == ipaddress.IPv6Network("fd00:db8:1::/64")


def test_detect_network_overrides() -> None:
    overrides = install.Overrides(
        gateway=ipaddress.IPv4Address("192.0.2.254"), ipv6_prefix=ipaddress.IPv6Network("2001:db8:0:2::/64")
    )
    network = install.detect_network(install.parse_link(NO_IPV6), None, overrides)
    assert network.gateway == ipaddress.IPv4Address("192.0.2.254")
    assert network.subnet6 == ipaddress.IPv6Network("2001:db8:0:2::/64")


@pytest.mark.parametrize(
    ("text", "route", "overrides", "message"),
    [
        (NO_IPV6, "default", install.Overrides(), "no stable global IPv6 address"),
        (ETHERNET, None, install.Overrides(), "no default gateway; use --gateway"),
        (
            ETHERNET,
            "default",
            install.Overrides(gateway=ipaddress.IPv4Address("198.51.100.1")),
            "is not in eth0 subnet",
        ),
        (
            '[{"ifname": "lo", "link_type": "loopback", "addr_info": []}]',
            "default",
            install.Overrides(),
            "not an Ethernet interface",
        ),
        (
            '[{"ifname": "eth0", "link_type": "ether", "address": "02:00:5e:00:00:01"}]',
            "default",
            install.Overrides(),
            "no global IPv4",
        ),
    ],
)
def test_detect_network_errors(text: str, route: str | None, overrides: install.Overrides, message: str) -> None:
    chosen = install.parse_routes(ROUTES)[0] if route else None
    with pytest.raises(install.InstallError, match=message):
        install.detect_network(install.parse_link(text), chosen, overrides)


def network() -> install.Network:
    return install.detect_network(install.parse_link(ETHERNET), install.parse_routes(ROUTES)[0], install.Overrides())


def test_parse_ip_range() -> None:
    assert install.parse_ip_range(" 192.0.2.200/29 ", network()) == ipaddress.IPv4Network("192.0.2.200/29")
    # A single address is a /32.
    assert install.parse_ip_range("192.0.2.200", network()) == ipaddress.IPv4Network("192.0.2.200/32")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("192.0.2.201/29", "invalid IP range"),
        ("nonsense", "invalid IP range"),
        ("198.51.100.0/29", "is not inside subnet"),
        ("192.0.2.0/24", "is not inside subnet"),
        ("192.0.2.128/25", "too large"),
        ("192.0.2.8/29", "includes 192.0.2.10"),
        ("192.0.2.0/30", "includes 192.0.2.1,"),
        ("192.0.2.248/29", "includes 192.0.2.255"),
    ],
)
def test_parse_ip_range_errors(text: str, message: str) -> None:
    with pytest.raises(install.InstallError, match=message):
        install.parse_ip_range(text, network())


def test_parse_ipv6_prefix() -> None:
    assert install.parse_ipv6_prefix("2001:db8:0:1::/64") == ipaddress.IPv6Network("2001:db8:0:1::/64")
    with pytest.raises(install.InstallError, match="must be a /64"):
        install.parse_ipv6_prefix("2001:db8::/48")
    with pytest.raises(install.InstallError, match="invalid --ipv6-prefix"):
        install.parse_ipv6_prefix("192.0.2.0/24")


# --- Generated addresses ------------------------------------------------------------------------------------------


def test_generate_mac() -> None:
    assert install.generate_mac(lambda n: b"\xff" * n) == "fe:ff:ff:ff:ff:ff"
    assert install.generate_mac(lambda n: b"\x00" * n) == "02:00:00:00:00:00"
    first = int(install.generate_mac()[:2], 16)
    assert first & 0x02
    assert not first & 0x01


def test_generate_ip6() -> None:
    prefix = ipaddress.IPv6Network("2001:db8:0:1::/64")
    ids = iter([0, 1, 0xFDFF_FFFF_FFFF_FFFF, 0x1234, 0x5678])
    avoid = [ipaddress.IPv6Address("2001:db8:0:1::1234")]
    assert install.generate_ip6(prefix, avoid, lambda bits: next(ids)) == ipaddress.IPv6Address("2001:db8:0:1::5678")
    generated = install.generate_ip6(prefix)
    assert generated in prefix
    assert generated != ipaddress.IPv6Address("2001:db8:0:1::1")


# --- ARP ----------------------------------------------------------------------------------------------------------


def test_arp_request() -> None:
    frame = install.arp_request(MAC, ipaddress.IPv4Address("192.0.2.10"), ipaddress.IPv4Address("192.0.2.200"))
    assert frame.hex() == ("ffffffffffff02005e0000010806000108000604000102005e000001c000020a000000000000c00002c8")


def arp_reply(sender_mac: str, sender_ip: str, *, operation: int = 2, ethertype: int = 0x0806) -> bytes:
    sender = bytes.fromhex(sender_mac.replace(":", ""))
    return (
        bytes.fromhex("02005e000001")
        + sender
        + ethertype.to_bytes(2)
        + bytes.fromhex("000108000604")
        + operation.to_bytes(2)
        + sender
        + ipaddress.IPv4Address(sender_ip).packed
        + bytes.fromhex("02005e000001c000020a")
        + b"\x00" * 18
    )


def test_parse_arp_reply() -> None:
    reply = arp_reply("02:00:5E:00:00:C8", "192.0.2.200")
    assert install.parse_arp_reply(reply) == (ipaddress.IPv4Address("192.0.2.200"), "02:00:5e:00:00:c8")
    assert install.parse_arp_reply(arp_reply("02:00:5e:00:00:c8", "192.0.2.200", operation=1)) is None
    assert install.parse_arp_reply(arp_reply("02:00:5e:00:00:c8", "192.0.2.200", ethertype=0x0800)) is None
    assert install.parse_arp_reply(reply[:41]) is None


class FakeSocket:
    def __init__(self, replies: Sequence[bytes]) -> None:
        self.replies = list(replies)
        self.sent: list[bytes] = []
        self.bound: tuple[str, int] | None = None

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *args: object) -> None:
        pass

    def bind(self, address: tuple[str, int]) -> None:
        self.bound = address

    def send(self, data: bytes) -> int:
        self.sent.append(data)
        return len(data)

    def recv(self, size: int) -> bytes:
        return self.replies.pop(0)


def test_arp_probe() -> None:
    targets = list(ipaddress.IPv4Network("192.0.2.200/30"))
    replies = [
        arp_reply("02:00:5e:00:00:c9", "192.0.2.201"),
        arp_reply("02:00:5e:00:00:02", "192.0.2.2"),  # Not one we asked about.
        arp_reply("02:00:5e:00:00:c9", "192.0.2.201", operation=1),
    ]
    sock = FakeSocket(replies)

    def fake_select(
        read: list[object], write: list[object], error: list[object], timeout: float
    ) -> tuple[list[object], list[object], list[object]]:
        return (read if sock.replies else []), [], []

    with (
        mock.patch.object(socket, "socket", return_value=sock) as make_socket,
        mock.patch.object(select, "select", fake_select),
    ):
        answered = install.arp_probe("eth0", MAC, ipaddress.IPv4Address("192.0.2.10"), targets)
    make_socket.assert_called_once_with(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    assert sock.bound == ("eth0", 0)
    assert len(sock.sent) == 8
    assert answered == {ipaddress.IPv4Address("192.0.2.201"): "02:00:5e:00:00:c9"}


def test_arp_probe_gives_up_after_waiting() -> None:
    sock = FakeSocket([arp_reply("02:00:5e:00:00:c9", "192.0.2.201")])
    with mock.patch.object(socket, "socket", return_value=sock):
        answered = install.arp_probe(
            "eth0", MAC, ipaddress.IPv4Address("192.0.2.10"), [ipaddress.IPv4Address("192.0.2.201")], wait=0
        )
    assert answered == {}


# --- The env file and time zone -----------------------------------------------------------------------------------


def test_parse_and_render_env_file() -> None:
    text = "# A comment\n\nNETRECON_LAN_MAC = 02:00:5e:00:00:02\nNETRECON_EXTRA=1\nnot a setting\nNETRECON_IMAGE=x:y\n"
    values = install.parse_env_file(text)
    assert values == {"NETRECON_LAN_MAC": "02:00:5e:00:00:02", "NETRECON_EXTRA": "1", "NETRECON_IMAGE": "x:y"}
    rendered = install.render_env_file(values)
    assert rendered.splitlines()[2:] == ["NETRECON_IMAGE=x:y", "NETRECON_LAN_MAC=02:00:5e:00:00:02", "NETRECON_EXTRA=1"]
    assert install.parse_env_file(rendered) == values


def test_example_env_has_every_key() -> None:
    example = install.parse_env_file((Path(__file__).resolve().parents[2] / "compose" / "example.env").read_text())
    assert set(install.ENV_KEYS) <= set(example)


@pytest.mark.parametrize(
    ("target", "zone"),
    [
        ("/usr/share/zoneinfo/Etc/UTC", "Etc/UTC"),
        ("../usr/share/zoneinfo/America/Argentina/Buenos_Aires", "America/Argentina/Buenos_Aires"),
        ("/usr/share/zoneinfo/posix/Europe/Paris", "Europe/Paris"),
        ("/usr/share/zoneinfo/", None),
        ("/etc/somewhere", None),
    ],
)
def test_time_zone_from_localtime(target: str, zone: str | None) -> None:
    assert install.time_zone_from_localtime(target) == zone


# --- The whole dry run --------------------------------------------------------------------------------------------


def test_dry_run_first_install() -> None:
    system = FakeSystem(answers=["192.0.2.200/29", "y"])
    status, stdout, stderr = dry_run(system)
    assert status == 0
    assert "outside the router's DHCP pool" in stderr
    assert stdout.startswith("# Would write /etc/opt/netrecon/netrecon.env:\n")
    values = env_values(stdout)
    assert list(values) == [*install.ENV_KEYS, install.PASSWORD_KEY]
    generated = {key: values.pop(key) for key in ("NETRECON_LAN_MAC", "NETRECON_LAN_IP6", install.PASSWORD_KEY)}
    assert values == {
        "NETRECON_IMAGE": f"ghcr.io/skissane/netrecon:sha-{COMMIT}",
        "NETRECON_DATA_DIR": "/var/opt/netrecon/db",
        "NETRECON_UPGRADE_DIR": "/var/opt/netrecon/upgrade",
        "NETRECON_TIME_ZONE": "Etc/UTC",
        "NETRECON_WEB_PORT": "8000",
        "NETRECON_LAN_INTERFACE": "eth0",
        "NETRECON_LAN_SUBNET": "192.0.2.0/24",
        "NETRECON_LAN_GATEWAY": "192.0.2.1",
        "NETRECON_LAN_IP_RANGE": "192.0.2.200/29",
        "NETRECON_LAN_SUBNET6": "2001:db8:0:1::/64",
        "NETRECON_HOST_MACS": MAC,
        "NETRECON_HOST_IPS": "192.0.2.10,fd00:db8:1::10,2001:db8:0:1:0:5eff:fe00:1,fe80::5eff:fe00:1",
    }
    assert int(generated["NETRECON_LAN_MAC"][:2], 16) & 0x03 == 0x02
    assert ipaddress.IPv6Address(generated["NETRECON_LAN_IP6"]) in ipaddress.IPv6Network("2001:db8:0:1::/64")
    assert len(generated[install.PASSWORD_KEY]) >= 20
    assert system.probed == list(ipaddress.IPv4Network("192.0.2.200/29"))
    assert "an address in 192.0.2.0/24, or a /32" in system.prompts[0]
    assert "outside the router's DHCP pool? [y/N]" in system.prompts[1]


def test_dry_run_with_flags() -> None:
    system = FakeSystem(interactive=False, links={"eth0": NO_IPV6}, time_zone=None)
    status, stdout, stderr = dry_run(
        system,
        "--yes",
        "--interface=eth0",
        "--gateway=192.0.2.254",
        "--ip-range=192.0.2.200/29",
        "--ipv6-prefix=2001:db8:0:2::/64",
        "--env-file=/tmp/netrecon-test.env",
    )
    assert (status, stderr) == (0, "")
    assert stdout.startswith("# Would write /tmp/netrecon-test.env:\n")
    values = env_values(stdout)
    assert values["NETRECON_LAN_GATEWAY"] == "192.0.2.254"
    assert values["NETRECON_LAN_SUBNET6"] == "2001:db8:0:2::/64"
    assert values["NETRECON_TIME_ZONE"] == "UTC"
    assert system.prompts == []
    assert system.warnings == ["can't determine the host's time zone; using UTC"]


def test_dry_run_interface_with_no_default_route() -> None:
    system = FakeSystem(routes="[]", answers=["192.0.2.200/29"])
    status, stdout, stderr = dry_run(system, "--yes", "--interface=eth0", "--gateway=192.0.2.1")
    assert status == 0, stderr
    assert env_values(stdout)["NETRECON_LAN_INTERFACE"] == "eth0"


def existing_env() -> str:
    values = {key: f"kept-{key}" for key in install.ENV_KEYS if key != "NETRECON_LAN_IP6"}
    values["NETRECON_NEIGH_INTERVAL_SECONDS"] = "30"
    values["NETRECON_LAN_IP_RANGE"] = "192.0.2.200/29"
    return install.render_env_file(values)


def test_dry_run_keeps_the_existing_env_file() -> None:
    system = FakeSystem(env_file=existing_env())
    status, stdout, stderr = dry_run(system)
    assert (status, stderr) == (0, "")
    values = env_values(stdout)
    assert values["NETRECON_LAN_MAC"] == "kept-NETRECON_LAN_MAC"
    assert values["NETRECON_NEIGH_INTERVAL_SECONDS"] == "30"
    # Only what was missing is filled in, with no questions asked.
    assert ipaddress.IPv6Address(values["NETRECON_LAN_IP6"]) in ipaddress.IPv6Network("2001:db8:0:1::/64")
    assert system.prompts == []
    assert system.probed == []
    # The image is always this checkout's, since re-running install.py is the upgrade.
    assert values["NETRECON_IMAGE"] == f"ghcr.io/skissane/netrecon:sha-{COMMIT}"
    # The netadmin user exists already, so there's no initial password to add.
    assert install.PASSWORD_KEY not in values


def test_dry_run_fills_in_missing_host_ips_on_upgrade() -> None:
    previous = {key: f"kept-{key}" for key in install.ENV_KEYS if key != "NETRECON_HOST_IPS"}
    previous["NETRECON_LAN_IP_RANGE"] = "192.0.2.200/29"
    system = FakeSystem(env_file=install.render_env_file(previous))
    status, stdout, stderr = dry_run(system)
    assert (status, stderr) == (0, "")
    values = env_values(stdout)
    assert values["NETRECON_HOST_MACS"] == "kept-NETRECON_HOST_MACS"
    assert values["NETRECON_HOST_IPS"] == "192.0.2.10,fd00:db8:1::10,2001:db8:0:1:0:5eff:fe00:1,fe80::5eff:fe00:1"
    # The temporary privacy address is excluded from NETRECON_HOST_IPS.
    assert "2001:db8:0:1:3c4d:5e6f:7a8b:9c0d" not in values["NETRECON_HOST_IPS"]


def test_dry_run_reconfigure_keeps_the_initial_password() -> None:
    env = existing_env() + f"{install.PASSWORD_KEY}=secret\n"
    status, stdout, stderr = dry_run(FakeSystem(env_file=env), "--reconfigure", "--yes", "--ip-range=192.0.2.200/29")
    assert status == 0, stderr
    assert env_values(stdout)[install.PASSWORD_KEY] == "secret"


def test_dry_run_image_flags() -> None:
    image = f"ghcr.io/skissane/netrecon:sha-{OLDER}"
    status, stdout, stderr = dry_run(FakeSystem(env_file=existing_env()), f"--image={image}")
    assert status == 0, stderr
    assert env_values(stdout)["NETRECON_IMAGE"] == image
    status, stdout, stderr = dry_run(FakeSystem(env_file=existing_env()), "--build")
    assert status == 0, stderr
    assert env_values(stdout)["NETRECON_IMAGE"] == f"netrecon:local-{COMMIT}"


def test_dry_run_reconfigure() -> None:
    system = FakeSystem(env_file=existing_env(), answers=["", "yes"])
    status, stdout, stderr = dry_run(system, "--reconfigure")
    assert status == 0, stderr
    values = env_values(stdout)
    assert values["NETRECON_LAN_INTERFACE"] == "eth0"
    assert values["NETRECON_LAN_MAC"] != "kept-NETRECON_LAN_MAC"
    assert "NETRECON_NEIGH_INTERVAL_SECONDS" not in values
    # The previous range is offered as the default.
    assert "[192.0.2.200/29]" in system.prompts[0]
    assert values["NETRECON_LAN_IP_RANGE"] == "192.0.2.200/29"


def test_dry_run_public_hosts() -> None:
    status, stdout, stderr = dry_run(
        FakeSystem(env_file=existing_env()), "--public-hosts= A.example.com, b.example.com"
    )
    assert status == 0, stderr
    values = env_values(stdout)
    assert values["NETRECON_PUBLIC_HOSTS"] == "a.example.com,b.example.com"
    assert list(values)[-2:] == ["NETRECON_PUBLIC_HOSTS", "NETRECON_NEIGH_INTERVAL_SECONDS"]

    env = existing_env() + "NETRECON_PUBLIC_HOSTS=a.example.com\n"
    # Kept on upgrades, and with --reconfigure, which detects only the network again.
    for args in ([], ["--reconfigure", "--yes", "--ip-range=192.0.2.200/29"]):
        status, stdout, stderr = dry_run(FakeSystem(env_file=env), *args)
        assert status == 0, stderr
        assert env_values(stdout)["NETRECON_PUBLIC_HOSTS"] == "a.example.com"
    # Given empty, removed.
    status, stdout, stderr = dry_run(FakeSystem(env_file=env), "--public-hosts=")
    assert status == 0, stderr
    assert "NETRECON_PUBLIC_HOSTS" not in env_values(stdout)

    status, stdout, stderr = dry_run(FakeSystem(env_file=env), "--public-hosts=https://a.example.com")
    assert status == 1
    assert "--public-hosts: https://a.example.com: not a hostname" in stderr


def test_dry_run_cf_access() -> None:
    aud = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    status, stdout, stderr = dry_run(
        FakeSystem(env_file=existing_env()),
        "--cf-access-team=Example.CloudflareAccess.com/",
        f"--cf-access-aud= {aud} ",
    )
    assert status == 0, stderr
    values = env_values(stdout)
    assert values["NETRECON_CF_ACCESS_TEAM_DOMAIN"] == "https://example.cloudflareaccess.com"
    assert values["NETRECON_CF_ACCESS_AUD"] == aud
    assert list(values)[-3:] == [
        "NETRECON_CF_ACCESS_TEAM_DOMAIN",
        "NETRECON_CF_ACCESS_AUD",
        "NETRECON_NEIGH_INTERVAL_SECONDS",
    ]

    # Kept on upgrades and with --reconfigure.
    env = existing_env() + (
        f"NETRECON_CF_ACCESS_TEAM_DOMAIN=https://example.cloudflareaccess.com\nNETRECON_CF_ACCESS_AUD={aud}\n"
    )
    for args in ([], ["--reconfigure", "--yes", "--ip-range=192.0.2.200/29"]):
        status, stdout, stderr = dry_run(FakeSystem(env_file=env), *args)
        assert status == 0, stderr
        kept = env_values(stdout)
        assert kept["NETRECON_CF_ACCESS_TEAM_DOMAIN"] == "https://example.cloudflareaccess.com"
        assert kept["NETRECON_CF_ACCESS_AUD"] == aud

    # Given empty, removed.
    status, stdout, stderr = dry_run(FakeSystem(env_file=env), "--cf-access-team=", "--cf-access-aud=")
    assert status == 0, stderr
    cleared = env_values(stdout)
    assert "NETRECON_CF_ACCESS_TEAM_DOMAIN" not in cleared
    assert "NETRECON_CF_ACCESS_AUD" not in cleared

    # Invalid values rejected.
    status, _, stderr = dry_run(FakeSystem(env_file=env), "--cf-access-team=http://example.cloudflareaccess.com")
    assert status == 1
    assert "--cf-access-team:" in stderr

    status, _, stderr = dry_run(FakeSystem(env_file=env), "--cf-access-team=https://example.cloudflareaccess.com/path")
    assert status == 1
    assert "--cf-access-team:" in stderr

    status, _, stderr = dry_run(FakeSystem(env_file=env), "--cf-access-aud=bad aud")
    assert status == 1
    assert "--cf-access-aud:" in stderr


def test_dry_run_without_root_skips_the_arp_check() -> None:
    system = FakeSystem(arp_error=PermissionError())
    status, stdout, stderr = dry_run(system, "--yes", "--ip-range=192.0.2.200/29")
    assert status == 0, stderr
    assert system.warnings == ["skipping ARP check of 192.0.2.200/29 (needs root)"]


@pytest.mark.parametrize(
    ("system", "args", "message"),
    [
        (FakeSystem(failing=["docker version"]), [], "`docker version"),
        (FakeSystem(failing=["docker compose"]), [], "`docker compose version"),
        (FakeSystem(routes="[]"), [], "no IPv4 default route"),
        (FakeSystem(), ["--interface=wlan0"], "wlan0: Wi-Fi interfaces are not supported"),
        (FakeSystem(), ["--interface=eth9", "--gateway=192.0.2.1"], 'Device "eth9" does not exist'),
        (FakeSystem(links={"eth0": NO_IPV6}), [], "--ipv6-prefix"),
        (FakeSystem(), ["--gateway=nonsense"], "--gateway"),
        (FakeSystem(), ["--ipv6-prefix=2001:db8::/48"], "must be a /64"),
        (
            FakeSystem(env_file=existing_env()),
            ["--interface=eth0", "--ip-range=192.0.2.200/29"],
            "--interface, --ip-range require --reconfigure",
        ),
        (FakeSystem(interactive=False), [], "no terminal to prompt on; use --ip-range"),
        (FakeSystem(answers=[""]), [], "no IP range given"),
        (FakeSystem(answers=["192.0.2.8/29"]), [], "includes 192.0.2.10"),
        (
            FakeSystem(arp={ipaddress.IPv4Address("192.0.2.201"): "02:00:5e:00:00:c9"}),
            ["--ip-range=192.0.2.200/29"],
            r"are in use: 192.0.2.201 \(02:00:5e:00:00:c9\)",
        ),
        (
            FakeSystem(interactive=False),
            ["--ip-range=192.0.2.200/29"],
            "use --yes to confirm the IP range",
        ),
        (FakeSystem(answers=["n"]), ["--ip-range=192.0.2.200/29"], "aborted"),
    ],
)
def test_dry_run_errors(system: FakeSystem, args: list[str], message: str) -> None:
    status, stdout, stderr = dry_run(system, *args)
    assert (status, stdout) == (1, "")
    assert "install.py: error: " in stderr
    assert re.search(message, stderr), stderr


# --- The real System ----------------------------------------------------------------------------------------------


def test_system_run() -> None:
    system = install.System()
    assert system.run([sys.executable, "-c", "print('hello')"]) == "hello\n"
    with pytest.raises(install.InstallError, match="no-such-command: command not found"):
        system.run(["no-such-command"])
    with pytest.raises(install.InstallError, match="failed: oops"):
        system.run([sys.executable, "-c", "import sys; sys.exit('oops')"])
    with pytest.raises(install.InstallError, match="failed: exit status 3"):
        system.run([sys.executable, "-c", "import sys; sys.exit(3)"])
    with (
        mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 60)),
        pytest.raises(install.InstallError, match="took too long"),
    ):
        system.run(["sleep", "100"])


def test_system_files(tmp_path: Path) -> None:
    system = install.System()
    assert system.read_env_file(tmp_path / "missing.env") is None
    (tmp_path / "netrecon.env").write_text("NETRECON_WEB_PORT=8001\n")
    assert system.read_env_file(tmp_path / "netrecon.env") == {"NETRECON_WEB_PORT": "8001"}
    assert system.is_wireless("no-such-interface") is False


def test_system_time_zone(tmp_path: Path) -> None:
    system = install.System()
    with mock.patch.object(os, "readlink", return_value="/usr/share/zoneinfo/Etc/UTC"):
        assert system.time_zone() == "Etc/UTC"
    timezone = tmp_path / "timezone"
    timezone.write_text("Etc/UTC\n")
    real_path = Path

    def fake_path(*parts: str) -> Path:
        return timezone if parts == ("/etc/timezone",) else real_path(*parts)

    with mock.patch.object(os, "readlink", side_effect=OSError), mock.patch.object(install, "Path", fake_path):
        assert system.time_zone() == "Etc/UTC"
        timezone.unlink()
        assert system.time_zone() is None


def test_system_prompts_and_warnings() -> None:
    system = install.System()
    stderr = io.StringIO()
    with mock.patch("builtins.input", return_value="y") as fake_input, contextlib.redirect_stderr(stderr):
        assert system.ask("Sure? ") == "y"
        system.warn("careful")
    fake_input.assert_called_once_with()
    assert stderr.getvalue() == "Sure? install.py: warning: careful\n"
    assert system.interactive() in (True, False)


def test_system_arp_probe_needs_root() -> None:
    with mock.patch.object(install, "arp_probe", return_value={}) as probe:
        assert install.System().arp_probe("eth0", MAC, ipaddress.IPv4Address("192.0.2.10"), []) == {}
    probe.assert_called_once()


def test_runs_on_the_hosts_python() -> None:
    """The script runs as a program, with no third-party imports."""
    script = Path(install.__file__)
    assert os.access(script, os.X_OK)
    result = subprocess.run([sys.executable, "-I", str(script), "--help"], capture_output=True, text=True, check=True)
    assert "--dry-run" in result.stdout


def test_arp_check_needs_root_for_a_real_install() -> None:
    system = FakeSystem(arp_error=PermissionError())
    with pytest.raises(install.InstallError, match="needs root"):
        install.choose_ip_range(system, network(), "192.0.2.200/29", None, yes=True, dry_run=False)


def test_build_env_knows_every_key() -> None:
    with (
        mock.patch.object(install, "ENV_KEYS", ("NETRECON_UNKNOWN",)),
        pytest.raises(AssertionError, match="NETRECON_UNKNOWN"),
    ):
        install.build_env(
            FakeSystem(),
            network(),
            existing=None,
            reconfigure=False,
            ip_range=None,
            optional={},
            yes=True,
            dry_run=True,
            image="netrecon:test",
            data_dir=Path("/var/opt/netrecon/db"),
            upgrade_dir=Path("/var/opt/netrecon/upgrade"),
        )


# --- Compose, the unit and the images -----------------------------------------------------------------------------

COMPOSE = (Path(__file__).resolve().parents[2] / "compose" / "compose.yaml").read_text()


def test_required_variables() -> None:
    assert install.required_variables("a: ${ONE:?set ONE}\nb: ${TWO:-x}\nc: ${THREE:?}\nd: $FOUR\n") == {"ONE", "THREE"}
    # install.py writes everything compose.yaml can't do without.
    assert install.required_variables(COMPOSE) <= set(install.ENV_KEYS)


def test_render_unit() -> None:
    unit = install.render_unit("/usr/bin/docker", install.Paths(), install.ENV_FILE)
    compose = "/usr/bin/docker compose --env-file /etc/opt/netrecon/netrecon.env -f /opt/netrecon/compose.yaml"
    assert f"ExecStart={compose} up -d --remove-orphans\n" in unit
    assert f"ExecStop={compose} down\n" in unit
    for line in ("Type=oneshot", "RemainAfterExit=yes", "After=docker.service network-online.target"):
        assert f"\n{line}\n" in unit
    assert unit.endswith("[Install]\nWantedBy=multi-user.target\n")


def test_render_upgrade_script() -> None:
    script = install.render_upgrade_script(Path("/srv/netrecon"))
    assert script.startswith("#!/bin/sh\n")
    assert 'exec /usr/bin/env python3 /srv/netrecon/install/upgrade.py "$@"\n' in script
    quoted = install.render_upgrade_script(Path("/srv/my repo/netrecon"))
    assert "exec /usr/bin/env python3 '/srv/my repo/netrecon/install/upgrade.py' \"$@\"\n" in quoted


def test_render_upgrade_units() -> None:
    path_unit = install.render_upgrade_path(Path("/var/opt/netrecon/upgrade/request"))
    assert "PathChanged=/var/opt/netrecon/upgrade/request\n" in path_unit
    assert "Unit=netrecon-upgrade.service\n" in path_unit
    assert path_unit.endswith("[Install]\nWantedBy=multi-user.target\n")

    service_unit = install.render_upgrade_service(
        Path("/var/opt/netrecon/upgrade"),
        Path("/usr/local/sbin/netrecon-upgrade"),
        Path("/srv/netrecon"),
    )
    assert "Type=oneshot\n" in service_unit
    assert "TimeoutStartSec=30min\n" in service_unit
    assert (
        "ExecStart=/usr/bin/env python3 /srv/netrecon/install/upgrade.py"
        " --service --upgrade-dir /var/opt/netrecon/upgrade"
        " --upgrade-script /usr/local/sbin/netrecon-upgrade\n" in service_unit
    )
    assert "[Install]" not in service_unit

    quoted = install.render_upgrade_service(
        Path("/var/my upgrade"),
        Path("/usr/local/sbin/my upgrade"),
        Path("/srv/my repo"),
    )
    assert (
        "ExecStart=/usr/bin/env python3 '/srv/my repo/install/upgrade.py'"
        " --service --upgrade-dir '/var/my upgrade'"
        " --upgrade-script '/usr/local/sbin/my upgrade'\n" in quoted
    )


def image_line(reference: str, created: str) -> str:
    repository, tag = reference.rsplit(":", 1)
    return json.dumps({"Repository": repository, "Tag": tag, "ID": "0123", "CreatedAt": f"{created} +0000 UTC"})


IMAGES = "\n".join(
    [
        image_line("ghcr.io/skissane/netrecon:sha-5", "2026-11-29 10:00:00"),
        image_line("ghcr.io/skissane/netrecon:latest", "2026-11-29 10:00:00"),
        image_line("netrecon:local-4", "2026-11-28 10:00:00"),
        image_line("ghcr.io/skissane/netrecon:sha-3", "2026-11-27 10:00:00"),
        image_line("ghcr.io/skissane/netrecon:sha-2", "2026-11-26 10:00:00"),
        image_line("netrecon:local-1", "2026-11-25 10:00:00"),
        image_line("netrecon:latest", "2026-11-24 10:00:00"),
        image_line("python:3.14-slim", "2026-01-01 10:00:00"),
        "",
        json.dumps({"Repository": "<none>", "Tag": "<none>", "ID": "4567", "CreatedAt": "x"}),
        "",
    ]
)


def test_parse_images() -> None:
    images = install.parse_images(IMAGES)
    assert len(images) == 8
    assert images[0] == install.Image(
        "ghcr.io/skissane/netrecon:sha-5", datetime.datetime(2026, 11, 29, 10, tzinfo=datetime.UTC)
    )


def test_images_to_prune() -> None:
    images = install.parse_images(IMAGES)
    # Only install.py's own images, and not the three newest of those.
    assert install.images_to_prune(images, "ghcr.io/skissane/netrecon:sha-5") == [
        "ghcr.io/skissane/netrecon:sha-2",
        "netrecon:local-1",
    ]
    # Never the one in use, even when it's older (after a rollback).
    assert install.images_to_prune(reversed(images), "ghcr.io/skissane/netrecon:sha-2") == ["netrecon:local-1"]


# --- Installing, upgrading and uninstalling -----------------------------------------------------------------------


def paths(root: Path) -> install.Paths:
    return install.Paths(
        compose_dir=root / "opt",
        config_dir=root / "etc",
        state_dir=root / "var",
        unit_file=root / "systemd" / "netrecon.service",
        upgrade_script=root / "sbin" / "netrecon-upgrade",
    )


def make_release(where: install.Paths, commit: str = COMMIT) -> Path:
    """A release of ``commit``, as install.py copies it out of the image (but with an empty install/)."""
    release = where.releases_dir / commit
    (release / "compose").mkdir(parents=True, exist_ok=True)
    (release / "compose" / "compose.yaml").write_text(COMPOSE)
    (release / "install").mkdir(exist_ok=True)
    return release.resolve()


def run_main(
    system: FakeSystem, where: install.Paths, *args: str, release: str | None = COMMIT
) -> tuple[int, str, str]:
    """Run install.py from ``release``'s release, or with None from this checkout."""
    stdout, stderr = io.StringIO(), io.StringIO()
    source = make_release(where, release) if release is not None else install.REPO_DIR
    with (
        mock.patch.object(install, "REPO_DIR", source),
        contextlib.redirect_stdout(stdout),
        contextlib.redirect_stderr(stderr),
    ):
        status = install.main(list(args), system, where)
    return status, stdout.getvalue(), stderr.getvalue()


def mode(path: Path) -> int:
    return path.stat().st_mode & 0o7777


def test_first_install(tmp_path: Path) -> None:
    where = paths(tmp_path)
    system = FakeSystem(files=True, answers=["192.0.2.200/29"], images=IMAGES)
    status, stdout, stderr = run_main(system, where, "--yes", "--public-hosts=netrecon.example.com")
    assert status == 0, stderr
    image = f"ghcr.io/skissane/netrecon:sha-{COMMIT}"

    assert where.compose_file.read_text() == COMPOSE
    assert mode(where.compose_file) == 0o644
    assert mode(where.env_file) == 0o600
    values = install.parse_env_file(where.env_file.read_text())
    assert values["NETRECON_IMAGE"] == image
    assert values["NETRECON_DATA_DIR"] == str(where.data_dir)
    assert values["NETRECON_UPGRADE_DIR"] == str(where.upgrade_dir)
    assert values["NETRECON_LAN_IP_RANGE"] == "192.0.2.200/29"
    password = values[install.PASSWORD_KEY]
    assert f"Admin user: netadmin\nInitial password: {password}\n" in stdout

    for directory in (where.data_dir, where.data_dir / "backups"):
        assert mode(directory) == 0o2770
        assert (directory, 10001, 10001) in system.chowned
    assert mode(where.upgrade_dir) == 0o755
    request_file = where.upgrade_dir / "request"
    assert request_file.is_file()
    assert mode(request_file) == 0o660
    assert (request_file, 10001, 10001) in system.chowned
    assert where.unit_file.read_text() == install.render_unit("/usr/bin/docker", where, where.env_file)
    assert mode(where.unit_file) == 0o644
    assert where.current.readlink() == (where.releases_dir / COMMIT).resolve()
    assert where.upgrade_script.read_text() == install.render_upgrade_script(where.current)
    assert mode(where.upgrade_script) == 0o755
    assert where.upgrade_unit_file.read_text() == install.render_upgrade_service(
        where.upgrade_dir, where.upgrade_script, where.current
    )
    assert mode(where.upgrade_unit_file) == 0o644
    assert where.upgrade_path_file.read_text() == install.render_upgrade_path(request_file)
    assert mode(where.upgrade_path_file) == 0o644

    init_status_cmd = (
        f"{sys.executable} {where.current / 'install' / 'upgrade.py'} --init-status --upgrade-dir {where.upgrade_dir}"
    )
    assert system.commands[-12:] == [
        f"docker image inspect {image}",
        f"docker pull {image}",
        init_status_cmd.removeprefix("/usr/bin/"),
        "systemctl daemon-reload",
        "systemctl enable --quiet netrecon",
        "systemctl is-active --quiet netrecon-upgrade.path",
        "systemctl enable --now --quiet netrecon-upgrade.path",
        "systemctl is-active --quiet netrecon",
        "systemctl start netrecon",
        "docker image ls --format {{json .}}",
        # The listing hasn't the new image in it, so it keeps three more.
        "docker image rm ghcr.io/skissane/netrecon:sha-2",
        "docker image rm netrecon:local-1",
    ]
    assert "Removed old image netrecon:local-1" in stdout
    assert "Web UI: http://127.0.0.1:8000/" in stdout
    assert "Web UI: https://netrecon.example.com/" in stdout
    assert f"Health check: sudo {where.current}/install/install.py --check" in stdout


def upgrade_env(where: install.Paths) -> str:
    values = {key: f"kept-{key}" for key in install.ENV_KEYS if key != "NETRECON_LAN_IP6"}
    values["NETRECON_DATA_DIR"] = str(where.data_dir)
    values["NETRECON_UPGRADE_DIR"] = str(where.upgrade_dir)
    values["NETRECON_IMAGE"] = "ghcr.io/skissane/netrecon:sha-old"
    values["NETRECON_WEB_PORT"] = "8001"
    return install.render_env_file(values)


def test_upgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # As the upgrade service runs it, so it marks each phase.
    monkeypatch.setenv(install.PHASES_ENV, "1")
    where = paths(tmp_path)
    where.config_dir.mkdir()
    where.env_file.write_text(upgrade_env(where))
    where.data_dir.mkdir(parents=True)
    database = where.data_dir / "netrecon.sqlite3"
    database.write_text("")
    database.chmod(0o640)
    (where.data_dir / "netrecon.sqlite3-wal").write_text("")
    image = f"ghcr.io/skissane/netrecon:sha-{COMMIT}"
    system = FakeSystem(files=True, active=True, local_images=[image])
    status, stdout, stderr = run_main(system, where)
    assert status == 0, stderr

    values = install.parse_env_file(where.env_file.read_text())
    # The new image, and the value the newer compose.yaml needs, but nothing else changed.
    assert values["NETRECON_IMAGE"] == image
    assert ipaddress.IPv6Address(values["NETRECON_LAN_IP6"]) in ipaddress.IPv6Network("2001:db8:0:1::/64")
    assert values["NETRECON_LAN_MAC"] == "kept-NETRECON_LAN_MAC"
    assert install.PASSWORD_KEY not in values
    assert "initial password" not in stdout
    assert mode(database) == 0o660
    assert f"Set mode 0660 on {database}" in stdout
    assert mode(where.data_dir / "netrecon.sqlite3-wal") == 0o660
    # The image was here already, so it isn't pulled again.
    assert f"docker pull {image}" not in system.commands
    assert "systemctl restart netrecon" in system.commands
    assert "http://127.0.0.1:8001/" in stdout
    phases = [line.removeprefix(install.PHASE_MARKER) for line in stdout.splitlines() if install.PHASE_MARKER in line]
    assert phases == ["image", "setup", "restart", "prune"]

    # Running it again changes nothing; even rewriting the upgrade wrapper or upgrade units doesn't restart netrecon.
    where.upgrade_script.write_text("#!/bin/sh\n# outdated\n")
    where.upgrade_unit_file.write_text("# outdated\n")
    where.upgrade_path_file.write_text("# outdated\n")
    system = FakeSystem(files=True, active=True, local_images=[image])
    status, stdout, stderr = run_main(system, where)
    assert status == 0, stderr
    assert where.upgrade_script.read_text() == install.render_upgrade_script(where.current)
    assert mode(where.upgrade_script) == 0o755
    assert "netrecon is already running and up to date" in stdout
    assert f"{install.PHASE_MARKER}restart" not in stdout
    assert "systemctl restart netrecon-upgrade.path" in system.commands
    assert "systemctl restart netrecon" not in system.commands
    assert "systemctl start netrecon" not in system.commands
    assert "systemctl restart netrecon-upgrade.service" not in system.commands


def test_install_with_build_needs_buildx(tmp_path: Path) -> None:
    where = paths(tmp_path)
    where.config_dir.mkdir()
    where.env_file.write_text(upgrade_env(where))
    system = FakeSystem(files=True, buildx=False)
    status, _, stderr = run_main(system, where, "--build", release=None)
    assert status == 1
    assert stderr == "install.py: error: docker buildx not found; install docker-buildx\n"
    assert not any(command.startswith("docker buildx build") for command in system.commands)
    assert not where.unit_file.exists()


def test_install_when_the_pull_fails(tmp_path: Path) -> None:
    where = paths(tmp_path)
    system = FakeSystem(files=True, failing=["docker pull"])
    status, stdout, stderr = run_main(system, where, "--yes", "--ip-range=192.0.2.200/29")
    assert status == 1
    assert "use --build" in stderr
    # Nothing was written, besides the release run_main made.
    assert list(tmp_path.iterdir()) == [where.compose_dir]
    assert list(where.compose_dir.iterdir()) == [where.releases_dir]


def test_install_when_the_service_fails(tmp_path: Path) -> None:
    system = FakeSystem(files=True, failing=["systemctl start"])
    status, stdout, stderr = run_main(system, paths(tmp_path), "--yes", "--ip-range=192.0.2.200/29")
    assert status == 1
    assert "See: journalctl -u netrecon" in stderr


def test_install_when_an_old_image_is_in_use(tmp_path: Path) -> None:
    system = FakeSystem(files=True, images=IMAGES, failing=["docker image rm"])
    status, stdout, stderr = run_main(system, paths(tmp_path), "--yes", "--ip-range=192.0.2.200/29")
    assert status == 0, stderr
    assert system.warnings == [
        f"can't remove old image {image}: `docker image rm {image}` failed"
        for image in ("ghcr.io/skissane/netrecon:sha-2", "netrecon:local-1")
    ]


def test_install_needs_everything_compose_needs(tmp_path: Path) -> None:
    system = FakeSystem(files=True)
    with mock.patch.object(install, "required_variables", return_value={"NETRECON_NEW", "NETRECON_IMAGE"}):
        status, stdout, stderr = run_main(system, paths(tmp_path), "--yes", "--ip-range=192.0.2.200/29")
    assert status == 1
    assert "compose.yaml requires variables install.py doesn't set: NETRECON_NEW" in stderr


def test_install_needs_the_compose_file(tmp_path: Path) -> None:
    where = paths(tmp_path)
    release = where.releases_dir / COMMIT
    release.mkdir(parents=True)
    with (
        mock.patch.object(install, "REPO_DIR", release.resolve()),
        contextlib.redirect_stdout(io.StringIO()),
        contextlib.redirect_stderr(io.StringIO()) as stderr_buffer,
    ):
        status = install.main(["--yes", "--ip-range=192.0.2.200/29"], FakeSystem(files=True), where)
    stderr = stderr_buffer.getvalue()
    assert status == 1
    assert "compose/compose.yaml not found" in stderr


def test_install_needs_docker_on_the_path(tmp_path: Path) -> None:
    system = FakeSystem(files=True)
    with mock.patch.object(system, "which", return_value=None):
        status, stdout, stderr = run_main(system, paths(tmp_path), "--yes", "--ip-range=192.0.2.200/29")
    assert status == 1
    assert "docker: command not found" in stderr


def installed(tmp_path: Path) -> install.Paths:
    where = paths(tmp_path)
    for directory in (
        where.compose_dir,
        where.config_dir,
        where.data_dir,
        where.upgrade_dir,
        where.unit_file.parent,
        where.upgrade_script.parent,
    ):
        directory.mkdir(parents=True)
    where.compose_file.write_text(COMPOSE)
    where.env_file.write_text(upgrade_env(where))
    (where.data_dir / "netrecon.sqlite3").write_text("")
    (where.upgrade_dir / "request").write_text("")
    where.unit_file.write_text("[Unit]\n")
    where.upgrade_unit_file.write_text("[Unit]\n")
    where.upgrade_path_file.write_text("[Path]\n")
    where.upgrade_script.write_text("#!/bin/sh\n")
    return where


def test_uninstall(tmp_path: Path) -> None:
    where = installed(tmp_path)
    where.current.symlink_to(make_release(where))
    system = FakeSystem(files=True)
    status, stdout, stderr = run_main(system, where, "--uninstall")
    assert status == 0, stderr
    assert system.commands == [
        "systemctl disable --now --quiet netrecon-upgrade.path",
        "systemctl stop --quiet netrecon-upgrade.service",
        "systemctl disable --now --quiet netrecon",
        "systemctl daemon-reload",
    ]
    assert not where.unit_file.exists()
    assert not where.upgrade_unit_file.exists()
    assert not where.upgrade_path_file.exists()
    # With the releases and the link to the current one.
    assert not where.compose_dir.exists()
    assert not where.upgrade_script.exists()
    assert f"Removed {where.upgrade_script}" in stdout
    assert where.env_file.exists()
    assert (where.data_dir / "netrecon.sqlite3").exists()
    assert "(use --purge to remove them)" in stdout


def test_uninstall_without_the_unit(tmp_path: Path) -> None:
    where = installed(tmp_path)
    where.unit_file.unlink()
    where.upgrade_unit_file.unlink()
    where.upgrade_path_file.unlink()
    system = FakeSystem(files=True)
    status, stdout, stderr = run_main(system, where, "--uninstall")
    assert status == 0, stderr
    assert system.commands == [
        f"docker compose --env-file {where.env_file} -f {where.compose_file} down",
    ]
    # And again, with nothing left to do.
    system = FakeSystem(files=True)
    assert run_main(system, where, "--uninstall")[0] == 0
    assert system.commands == []


def test_purge(tmp_path: Path) -> None:
    where = installed(tmp_path)
    system = FakeSystem(files=True, answers=["y"])
    status, stdout, stderr = run_main(system, where, "--uninstall", "--purge")
    assert status == 0, stderr
    assert "Delete the settings and database" in system.prompts[0]
    assert sorted(path.name for path in tmp_path.iterdir()) == ["sbin", "systemd"]
    assert f"Removed {where.state_dir}" in stdout


def test_purge_keeps_a_data_dir_elsewhere(tmp_path: Path) -> None:
    where = installed(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    elsewhere_upgrade = tmp_path / "elsewhere-upgrade"
    elsewhere_upgrade.mkdir()
    where.env_file.write_text(f"NETRECON_DATA_DIR={elsewhere}\nNETRECON_UPGRADE_DIR={elsewhere_upgrade}\n")
    system = FakeSystem(files=True)
    status, stdout, stderr = run_main(system, where, "--uninstall", "--purge", "--yes")
    assert status == 0, stderr
    assert system.warnings == [
        f"not removing {elsewhere} (outside {where.state_dir})",
        f"not removing {elsewhere_upgrade} (outside {where.state_dir})",
    ]
    assert elsewhere.exists()
    assert elsewhere_upgrade.exists()


@pytest.mark.parametrize(
    ("system", "args", "message"),
    [
        (FakeSystem(interactive=False), ["--uninstall", "--purge"], "use --yes to confirm --purge"),
        (FakeSystem(answers=["n"]), ["--uninstall", "--purge"], "aborted"),
        (FakeSystem(), ["--purge"], "--purge requires --uninstall"),
        (FakeSystem(), ["--uninstall", "--dry-run"], "--dry-run can't be used with --uninstall"),
        (FakeSystem(root=False), [], "must be run as root"),
        (FakeSystem(root=False), ["--uninstall"], "must be run as root"),
    ],
)
def test_install_errors(tmp_path: Path, system: FakeSystem, args: list[str], message: str) -> None:
    where = installed(tmp_path)
    status, stdout, stderr = run_main(system, where, *args)
    assert status == 1
    assert re.search(message, stderr), stderr
    assert where.env_file.exists()


def test_image_and_build_conflict() -> None:
    with contextlib.redirect_stderr(io.StringIO()), pytest.raises(SystemExit):
        install.parse_args(["--image=x", "--build"])


# --- The real System's files and commands -------------------------------------------------------------------------


def test_system_write_file(tmp_path: Path) -> None:
    system = install.System()
    path = tmp_path / "new" / "file"
    assert system.read_text(path) is None
    assert system.write_file(path, "one\n", 0o600) is True
    assert (path.read_text(), mode(path)) == ("one\n", 0o600)
    assert system.write_file(path, "one\n", 0o600) is False
    assert system.write_file(path, "one\n", 0o644) is True
    assert mode(path) == 0o644
    assert system.write_file(path, "two\n", 0o644) is True
    assert system.read_text(path) == "two\n"
    assert [child.name for child in path.parent.iterdir()] == ["file"]


def test_system_directories(tmp_path: Path) -> None:
    system = install.System()
    directory = tmp_path / "a" / "b"
    with mock.patch.object(os, "chown") as chown:
        system.make_dir(directory, 0o2770, owner=(10001, 10001))
    chown.assert_called_once_with(directory, 10001, 10001)
    assert mode(directory) == 0o2770
    system.make_dir(directory, 0o755)
    assert mode(directory) == 0o755
    file = directory / "file"
    assert system.chmod_if_exists(file, 0o660) is False
    file.write_text("")
    file.chmod(0o640)
    assert system.chmod_if_exists(file, 0o660) is True
    assert system.chmod_if_exists(file, 0o660) is False
    assert system.exists(file)
    assert system.remove(file) is True
    assert system.remove(file) is False
    assert system.remove(tmp_path / "a") is True
    assert not system.exists(tmp_path / "a")


def test_system_ensure_file(tmp_path: Path) -> None:
    system = install.System()
    request = tmp_path / "upgrade" / "request"
    uid, gid = os.getuid(), os.getgid()
    with mock.patch.object(os, "chown") as chown:
        system.ensure_file(request, 0o660, owner=(10001, 10001))
    assert request.is_file()
    assert mode(request) == 0o660
    chown.assert_called_once_with(request, 10001, 10001)

    # Already matching owner and mode -> no chown and no chmod.
    with mock.patch.object(os, "chown") as chown, mock.patch.object(os, "chmod") as chmod:
        system.ensure_file(request, 0o660, owner=(uid, gid))
    chown.assert_not_called()
    chmod.assert_not_called()

    # Different mode -> chmod runs, content is preserved.
    request.write_text("keep")
    request.chmod(0o600)
    with mock.patch.object(os, "chown") as chown:
        system.ensure_file(request, 0o660, owner=(uid, gid))
    chown.assert_not_called()
    assert mode(request) == 0o660
    assert request.read_text() == "keep"


def test_system_commands() -> None:
    system = install.System()
    assert system.succeeds([sys.executable, "-c", ""]) is True
    assert system.succeeds([sys.executable, "-c", "import sys; sys.exit(1)"]) is False
    assert system.succeeds(["no-such-command"]) is False
    assert system.which("no-such-command") is None
    assert system.is_root() == (os.geteuid() == 0)
    with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
        assert system.run(["true"], show_output=True) == ""
    run.assert_called_once_with(["true"], capture_output=False, text=True, timeout=60)
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        system.say("hello")
    assert stdout.getvalue() == "hello\n"


def test_head_commit_trusts_a_checkout_owned_by_another_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # As root without sudo, git sees the checkout as someone else's; this makes git treat any repository that way.
    env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, env={**os.environ, **env})
    subprocess.run(
        ["git", "-C", str(tmp_path), "commit", "-q", "--allow-empty", "-m", "x"],
        check=True,
        env={
            **os.environ,
            **env,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    with pytest.raises(install.InstallError, match="dubious ownership"):
        install.System().run(["git", "-C", str(tmp_path), "rev-parse", "HEAD"])
    assert re.fullmatch("[0-9a-f]{40}", install.head_commit(install.System(), tmp_path))


def test_cf_api_token(tmp_path: Path) -> None:
    where = paths(tmp_path)
    system = FakeSystem(files=True, answers=["192.0.2.200/29"], images=IMAGES)
    for args in (["--cf-api-token=test-token"], [], ["--cf-api-token="]):
        status, stdout, stderr = run_main(system, where, "--yes", *args)
        assert status == 0, stderr
        values = install.parse_env_file(where.env_file.read_text())
        assert values.get("NETRECON_CF_API_TOKEN") == (None if args == ["--cf-api-token="] else "test-token")
        assert "test-token" not in stdout + stderr
    status, stdout, stderr = dry_run(FakeSystem(env_file=existing_env()), "--cf-api-token=test-token")
    assert status == 0
    assert "test-token" not in stdout + stderr


def test_parse_cf_token() -> None:
    assert install.parse_cf_token(" abc_DEF-123 ") == "abc_DEF-123"
    assert not install.parse_cf_token("")
    with pytest.raises(install.InstallError, match="invalid token format"):
        install.parse_cf_token("bad token")


@pytest.mark.parametrize(("flag", "key"), [("deploy", "DEPLOY"), ("rest-api", "REST_API")])
def test_cf_service_token_settings_kept_until_given_again(tmp_path: Path, flag: str, key: str) -> None:
    where = paths(tmp_path)
    system = FakeSystem(files=True, answers=["192.0.2.200/29"], images=IMAGES)
    flags = [f"--cf-{flag}-aud=some-aud", f"--cf-{flag}-client-ids= one.access , two.access "]
    for args, aud, ids in (
        (flags, "some-aud", "one.access,two.access"),
        ([], "some-aud", "one.access,two.access"),
        ([f"--cf-{flag}-aud=", f"--cf-{flag}-client-ids="], None, None),
    ):
        status, _, stderr = run_main(system, where, "--yes", *args)
        assert status == 0, stderr
        values = install.parse_env_file(where.env_file.read_text())
        assert values.get(f"NETRECON_CF_{key}_AUD") == aud
        assert values.get(f"NETRECON_CF_{key}_CLIENT_IDS") == ids


def test_parse_cf_deploy_values() -> None:
    assert install.parse_cf_deploy_client_ids("a.access,,b.access") == "a.access,b.access"
    with pytest.raises(install.InstallError, match="not a client ID"):
        install.parse_cf_deploy_client_ids("a b")
    with pytest.raises(install.InstallError, match="--cf-deploy-aud: a b: must not contain whitespace"):
        install.parse_cf_deploy_aud("a b")
    assert install.parse_cf_rest_api_client_ids(" a.access ") == "a.access"
    with pytest.raises(install.InstallError, match="--cf-rest-api-client-ids: a/b: not a client ID"):
        install.parse_cf_rest_api_client_ids("a/b")
    with pytest.raises(install.InstallError, match="--cf-rest-api-aud: a b: must not contain whitespace"):
        install.parse_cf_rest_api_aud("a b")
