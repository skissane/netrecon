import ipaddress

import pytest

from netrecon.collector import lan
from tests.fixtures import read_fixture

SUBNET = ipaddress.ip_network("192.0.2.0/24")
SUBNET6 = ipaddress.ip_network("2001:db8:0:1::/64")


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
