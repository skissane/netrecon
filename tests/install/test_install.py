"""Tests for install/install.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import io
import ipaddress
import os
import re
import select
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
    ) -> None:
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

    @override
    def run(self, args: Sequence[str]) -> str:
        command = " ".join(args)
        if any(command.startswith(prefix) for prefix in self.failing):
            raise install.InstallError(f"`{command}` failed")
        match list(args):
            case ["docker", *_]:
                return "29.1.3\n"
            case ["ip", "-j", "route", "show", "default"]:
                return self.routes
            case ["ip", "-j", "addr", "show", "dev", interface]:
                if interface not in self.links:
                    raise install.InstallError(f'Device "{interface}" does not exist.')
                return self.links[interface]
            case ["git", "-C", _, "rev-parse", "HEAD"]:
                return COMMIT + "\n"
            case _:
                raise AssertionError(command)

    @override
    def is_wireless(self, interface: str) -> bool:
        return interface in self.wireless

    @override
    def time_zone(self) -> str | None:
        return self._time_zone

    @override
    def read_env_file(self, path: Path) -> dict[str, str] | None:
        return None if self.env_file is None else install.parse_env_file(self.env_file)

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
        (ETHERNET, None, install.Overrides(), "no default route with a gateway"),
        (
            ETHERNET,
            "default",
            install.Overrides(gateway=ipaddress.IPv4Address("198.51.100.1")),
            "isn't in eth0's subnet",
        ),
        (
            '[{"ifname": "lo", "link_type": "loopback", "addr_info": []}]',
            "default",
            install.Overrides(),
            "isn't an Ethernet interface",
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


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("192.0.2.201/29", "isn't an IPv4 range"),
        ("nonsense", "isn't an IPv4 range"),
        ("198.51.100.0/29", "inside the subnet"),
        ("192.0.2.0/24", "inside the subnet"),
        ("192.0.2.128/25", "too big"),
        ("192.0.2.8/29", "contains 192.0.2.10"),
        ("192.0.2.0/30", "contains 192.0.2.1"),
        ("192.0.2.248/29", "contains 192.0.2.255"),
    ],
)
def test_parse_ip_range_errors(text: str, message: str) -> None:
    with pytest.raises(install.InstallError, match=message):
        install.parse_ip_range(text, network())


def test_parse_ipv6_prefix() -> None:
    assert install.parse_ipv6_prefix("2001:db8:0:1::/64") == ipaddress.IPv6Network("2001:db8:0:1::/64")
    with pytest.raises(install.InstallError, match="must be a /64"):
        install.parse_ipv6_prefix("2001:db8::/48")
    with pytest.raises(install.InstallError, match="isn't an IPv6 prefix"):
        install.parse_ipv6_prefix("192.0.2.0/24")


# --- Generated addresses ------------------------------------------------------------------------------------------


def test_generate_mac() -> None:
    assert install.generate_mac(lambda n: b"\xff" * n) == "fe:ff:ff:ff:ff:ff"
    assert install.generate_mac(lambda n: b"\x00" * n) == "02:00:00:00:00:00"
    first = int(install.generate_mac()[:2], 16)
    assert first & 0x02 and not first & 0x01


def test_generate_ip6() -> None:
    prefix = ipaddress.IPv6Network("2001:db8:0:1::/64")
    ids = iter([0, 1, 0xFDFF_FFFF_FFFF_FFFF, 0x1234, 0x5678])
    avoid = [ipaddress.IPv6Address("2001:db8:0:1::1234")]
    assert install.generate_ip6(prefix, avoid, lambda bits: next(ids)) == ipaddress.IPv6Address("2001:db8:0:1::5678")
    generated = install.generate_ip6(prefix)
    assert generated in prefix and generated != ipaddress.IPv6Address("2001:db8:0:1::1")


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
    assert list(values) == list(install.ENV_KEYS)
    generated = {key: values.pop(key) for key in ("NETRECON_LAN_MAC", "NETRECON_LAN_IP6")}
    assert values == {
        "NETRECON_IMAGE": f"ghcr.io/skissane/netrecon:sha-{COMMIT}",
        "NETRECON_DATA_DIR": "/var/opt/netrecon/db",
        "NETRECON_TIME_ZONE": "Etc/UTC",
        "NETRECON_WEB_PORT": "8000",
        "NETRECON_LAN_INTERFACE": "eth0",
        "NETRECON_LAN_SUBNET": "192.0.2.0/24",
        "NETRECON_LAN_GATEWAY": "192.0.2.1",
        "NETRECON_LAN_IP_RANGE": "192.0.2.200/29",
        "NETRECON_LAN_SUBNET6": "2001:db8:0:1::/64",
        "NETRECON_HOST_MACS": MAC,
    }
    assert int(generated["NETRECON_LAN_MAC"][:2], 16) & 0x03 == 0x02
    assert ipaddress.IPv6Address(generated["NETRECON_LAN_IP6"]) in ipaddress.IPv6Network("2001:db8:0:1::/64")
    assert system.probed == list(ipaddress.IPv4Network("192.0.2.200/29"))
    assert "such as a /29" in system.prompts[0]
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
    assert system.warnings == ["Couldn't find the host's time zone, so using UTC"]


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


def test_dry_run_without_root_skips_the_arp_check() -> None:
    system = FakeSystem(arp_error=PermissionError())
    status, stdout, stderr = dry_run(system, "--yes", "--ip-range=192.0.2.200/29")
    assert status == 0, stderr
    assert system.warnings == ["Not checking 192.0.2.200/29 with ARP, which needs root"]


@pytest.mark.parametrize(
    ("system", "args", "message"),
    [
        (FakeSystem(failing=["docker version"]), [], "`docker version"),
        (FakeSystem(failing=["docker compose"]), [], "`docker compose version"),
        (FakeSystem(routes="[]"), [], "no IPv4 default route"),
        (FakeSystem(), ["--interface=wlan0"], "wlan0 is a Wi-Fi interface.*ipvlan"),
        (FakeSystem(), ["--interface=eth9", "--gateway=192.0.2.1"], 'Device "eth9" does not exist'),
        (FakeSystem(links={"eth0": NO_IPV6}), [], "--ipv6-prefix"),
        (FakeSystem(), ["--gateway=nonsense"], "--gateway"),
        (FakeSystem(), ["--ipv6-prefix=2001:db8::/48"], "must be a /64"),
        (
            FakeSystem(env_file=existing_env()),
            ["--interface=eth0", "--ip-range=192.0.2.200/29"],
            "--interface, --ip-range need --reconfigure",
        ),
        (FakeSystem(interactive=False), [], "Give the collector's IP range with --ip-range"),
        (FakeSystem(answers=[""]), [], "No IP range given"),
        (FakeSystem(answers=["192.0.2.8/29"]), [], "contains 192.0.2.10"),
        (
            FakeSystem(arp={ipaddress.IPv4Address("192.0.2.201"): "02:00:5e:00:00:c9"}),
            ["--ip-range=192.0.2.200/29"],
            r"already in use: 192.0.2.201 \(02:00:5e:00:00:c9\)",
        ),
        (
            FakeSystem(interactive=False),
            ["--ip-range=192.0.2.200/29"],
            "Confirm the IP range 192.0.2.200/29 with --yes",
        ),
        (FakeSystem(answers=["n"]), ["--ip-range=192.0.2.200/29"], "choose another IP range"),
    ],
)
def test_dry_run_errors(system: FakeSystem, args: list[str], message: str) -> None:
    status, stdout, stderr = dry_run(system, *args)
    assert (status, stdout) == (1, "")
    assert "install.py: error: " in stderr
    assert re.search(message, stderr), stderr


def test_only_dry_run_is_implemented() -> None:
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        assert install.main([], FakeSystem()) == 1
    assert "Only --dry-run is implemented" in stderr.getvalue()


# --- The real System ----------------------------------------------------------------------------------------------


def test_system_run() -> None:
    system = install.System()
    assert system.run([sys.executable, "-c", "print('hello')"]) == "hello\n"
    with pytest.raises(install.InstallError, match="no-such-command isn't installed"):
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
            yes=True,
            dry_run=True,
            commit=COMMIT,
        )
