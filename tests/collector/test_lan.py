import ipaddress
import json

import pytest

from netrecon.collector import lan
from netrecon.collector.tools import ToolError
from tests.fixtures import read_fixture

SUBNET = ipaddress.ip_network("192.0.2.0/24")
SUBNET6 = ipaddress.ip_network("2001:db8:0:1::/64")
LAN_GATEWAY = ipaddress.ip_address("192.0.2.1")


def test_parse_ip_addr() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    assert [link.name for link in links] == ["lo", "eth0", "eth1"]
    assert links[0].mac is None
    assert links[2].mac == "02:00:5e:00:00:f8"
    assert [str(a) for a in links[2].addresses] == ["192.0.2.248/24", "2001:db8:0:1::f8/64", "fe80::f8/64"]


@pytest.mark.parametrize("subnets", [[SUBNET], [SUBNET6], [SUBNET, SUBNET6]])
def test_find_lan_interface(subnets: list[lan.IPNetwork]) -> None:
    link = lan.find_lan_interface(lan.parse_ip_addr(read_fixture("ip_addr.json")), subnets)
    assert link.name == "eth1"


def test_find_lan_interface_none_matches() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    with pytest.raises(lan.LanInterfaceNotFound, match=r"203\.0\.113\.0/24"):
        lan.find_lan_interface(links, [ipaddress.ip_network("203.0.113.0/24")])


def test_find_lan_interface_needs_a_mac() -> None:
    # Loopback has 127.0.0.1 but no Ethernet MAC.
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    with pytest.raises(lan.LanInterfaceNotFound):
        lan.find_lan_interface(links, [ipaddress.ip_network("127.0.0.0/8")])


def test_detect_lan_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        assert args == ["ip", "-j", "addr", "show"]
        return read_fixture("ip_addr.json")

    monkeypatch.setattr(lan, "run_tool", fake_run_tool)
    assert lan.detect_lan_interface([SUBNET]).name == "eth1"


def test_parse_host_gateway_happy_path() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET, SUBNET6])
    gateway = lan.parse_host_gateway(
        read_fixture("ip_route_default_bridge.json"),
        links,
        lan_link,
        [SUBNET, SUBNET6],
        LAN_GATEWAY,
    )
    assert gateway == lan.HostGateway(interface="eth0", address=ipaddress.IPv4Address("198.51.100.1"))


def test_parse_host_gateway_skips_lan_interface_default_route() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])
    route_json = json.dumps([{"dst": "default", "gateway": "192.0.2.1", "dev": "eth1"}])
    assert lan.parse_host_gateway(route_json, links, lan_link, [SUBNET], LAN_GATEWAY) is None


def test_parse_host_gateway_rejects_gateway_in_lan_subnet_or_equal_to_lan_gateway() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])
    # Gateway inside a configured LAN subnet (even on eth0) must be rejected.
    route_json = read_fixture("ip_route_default_bridge.json")
    assert (
        lan.parse_host_gateway(
            route_json,
            links,
            lan_link,
            [SUBNET, ipaddress.ip_network("198.51.100.0/24")],
            LAN_GATEWAY,
        )
        is None
    )
    # Gateway equal to NETRECON_LAN_GATEWAY must also be rejected.
    assert (
        lan.parse_host_gateway(
            route_json,
            links,
            lan_link,
            [SUBNET],
            ipaddress.ip_address("198.51.100.1"),
        )
        is None
    )


def test_parse_host_gateway_rejects_off_link_ipv6_and_empty_routes() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])
    # Gateway not on-link on eth0 (203.0.113.1 is outside 198.51.100.0/24).
    off_link = json.dumps([{"dst": "default", "gateway": "203.0.113.1", "dev": "eth0"}])
    assert lan.parse_host_gateway(off_link, links, lan_link, [SUBNET], LAN_GATEWAY) is None
    # IPv6-only default route on eth0.
    v6_only = json.dumps([{"dst": "default", "gateway": "fe80::1", "dev": "eth0"}])
    assert lan.parse_host_gateway(v6_only, links, lan_link, [SUBNET], LAN_GATEWAY) is None
    # Empty route list or blank output.
    assert lan.parse_host_gateway("[]", links, lan_link, [SUBNET], LAN_GATEWAY) is None
    assert lan.parse_host_gateway("", links, lan_link, [SUBNET], LAN_GATEWAY) is None


def test_bridge_first_address() -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])
    assert lan.bridge_first_address(links, lan_link, [SUBNET], LAN_GATEWAY) == lan.HostGateway(
        interface="eth0", address=ipaddress.IPv4Address("198.51.100.1")
    )
    # Never on the LAN link, in a LAN subnet, or the LAN gateway.
    assert lan.bridge_first_address(links, links[1], [SUBNET], LAN_GATEWAY) is None
    assert lan.bridge_first_address(links, lan_link, [SUBNET, ipaddress.ip_network("198.51.100.0/24")]) is None
    assert lan.bridge_first_address(links, lan_link, [SUBNET], ipaddress.ip_address("198.51.100.1")) is None
    # Not the link's own address, and not from a /31 or /32.
    own = lan.Link("eth0", "02:00:5e:00:00:02", (ipaddress.ip_interface("198.51.100.1/24"),))
    tiny = lan.Link("eth0", "02:00:5e:00:00:02", (ipaddress.ip_interface("198.51.100.2/31"),))
    assert lan.bridge_first_address([own, tiny, lan_link], lan_link, [SUBNET]) is None


def test_detect_host_gateway_without_bridge_default_route(monkeypatch: pytest.MonkeyPatch) -> None:
    # The only default route is via the LAN.
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])

    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        if args == ["ip", "-j", "route", "show", "default"]:
            return json.dumps([{"dst": "default", "gateway": "192.0.2.1", "dev": "eth1", "flags": []}])
        return read_fixture("ip_addr.json")

    monkeypatch.setattr(lan, "run_tool", fake_run_tool)
    assert lan.detect_host_gateway(lan_link, [SUBNET, SUBNET6], LAN_GATEWAY) == lan.HostGateway(
        interface="eth0", address=ipaddress.IPv4Address("198.51.100.1")
    )


def test_detect_host_gateway_and_tool_error(monkeypatch: pytest.MonkeyPatch) -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])

    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        if args == ["ip", "-j", "route", "show", "default"]:
            return read_fixture("ip_route_default_bridge.json")
        if args == ["ip", "-j", "addr", "show"]:
            return read_fixture("ip_addr.json")
        raise AssertionError(f"unexpected args: {args}")

    monkeypatch.setattr(lan, "run_tool", fake_run_tool)
    assert lan.detect_host_gateway(lan_link, [SUBNET, SUBNET6], LAN_GATEWAY) == lan.HostGateway(
        interface="eth0", address=ipaddress.IPv4Address("198.51.100.1")
    )

    # A default route via the bridge wins over the network's first address.
    def other_gateway_run_tool(args: list[str], *, timeout: float) -> str:
        if args == ["ip", "-j", "route", "show", "default"]:
            return read_fixture("ip_route_default_bridge.json").replace("198.51.100.1", "198.51.100.254")
        return fake_run_tool(args, timeout=timeout)

    monkeypatch.setattr(lan, "run_tool", other_gateway_run_tool)
    assert lan.detect_host_gateway(lan_link, [SUBNET, SUBNET6], LAN_GATEWAY) == lan.HostGateway(
        interface="eth0", address=ipaddress.IPv4Address("198.51.100.254")
    )

    def failing_run_tool(args: list[str], *, timeout: float) -> str:
        raise ToolError("ip failed")

    monkeypatch.setattr(lan, "run_tool", failing_run_tool)
    with pytest.raises(ToolError, match="ip failed"):
        lan.detect_host_gateway(lan_link, [SUBNET], LAN_GATEWAY)


@pytest.mark.parametrize("route_json", ["{}", '["default"]', '[{"dst": "198.51.100.0/24", "dev": "eth0"}]'])
def test_parse_host_gateway_ignores_other_json(route_json: str) -> None:
    links = lan.parse_ip_addr(read_fixture("ip_addr.json"))
    lan_link = lan.find_lan_interface(links, [SUBNET])
    assert lan.parse_host_gateway(route_json, links, lan_link, [SUBNET], LAN_GATEWAY) is None
