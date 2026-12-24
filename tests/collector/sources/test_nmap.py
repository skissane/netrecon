import ipaddress
from datetime import UTC, datetime

import pytest

from netrecon.collector.sources import nmap
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ALLOWED = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("2001:db8:0:1::/64"),
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.0.2.20", ipaddress.IPv4Address("192.0.2.20")),
        ("  2001:db8:0:1::30  ", ipaddress.IPv6Address("2001:db8:0:1::30")),
        ("fe80::14", ipaddress.IPv6Address("fe80::14")),
        ("169.254.1.2", ipaddress.IPv4Address("169.254.1.2")),
    ],
)
def test_validate_target_accepts_lan_and_link_local(
    raw: str, expected: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> None:
    assert nmap.validate_target(raw, ALLOWED, host_ips={ipaddress.ip_address("192.0.2.10")}) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "server.local",
        "192.0.2.0/24",
        "-sP",
        "--script=vuln",
        "127.0.0.1",
        "::1",
        "224.0.0.251",
        "ff02::1",
        "0.0.0.0",
        "::",
        "192.0.2.10",
        "198.51.100.20",
        "2001:db8:99::1",
        "fe80::14%eth1",
    ],
)
def test_validate_target_rejects_invalid_and_disallowed(raw: str) -> None:
    with pytest.raises(ValueError):
        nmap.validate_target(raw, ALLOWED, host_ips={ipaddress.ip_address("192.0.2.10")})


def test_run_builds_ipv4_and_ipv6_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], float]] = []

    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        calls.append((list(args), timeout))
        return "<nmaprun/>"

    monkeypatch.setattr(nmap, "run_tool", fake_run_tool)

    out4 = nmap.run("eth1", ipaddress.IPv4Address("192.0.2.20"), timeout=120.0)
    assert out4 == "<nmaprun/>"
    out6 = nmap.run("eth1", ipaddress.IPv6Address("2001:db8:0:1::30"), timeout=60.0)
    assert out6 == "<nmaprun/>"

    args4, timeout4 = calls[0]
    assert timeout4 == 120.0
    assert args4[0] == "nmap"
    assert "--privileged" in args4
    assert "-oX" in args4
    assert "-6" not in args4
    assert args4[-6:] == ["-e", "eth1", "--host-timeout", "110s", "--", "192.0.2.20"]

    args6, timeout6 = calls[1]
    assert timeout6 == 60.0
    assert "-6" in args6
    assert args6[-7:] == ["-e", "eth1", "-6", "--host-timeout", "50s", "--", "2001:db8:0:1::30"]


def test_run_rejects_unknown_profile() -> None:
    with pytest.raises(ValueError, match="unknown profile"):
        nmap.run("eth1", ipaddress.IPv4Address("192.0.2.20"), profile="bogus")


def test_parse_ipv4_fixture() -> None:
    result = nmap.parse(read_fixture("nmap_ipv4.xml"), SEEN)
    assert result.host_up is True
    assert result.summary == "3 open ports (22/tcp, 80/tcp, 443/tcp); OS: Linux 5.4 - 5.15 (96%)"
    assert len(result.observations) == 1
    obs = result.observations[0]
    assert obs.mac == "02:00:5e:00:00:14"
    assert obs.source == "nmap"
    assert obs.seen == SEEN
    assert obs.address == ipaddress.IPv4Address("192.0.2.20")
    assert obs.facts == (
        ("device_type", "general purpose"),
        ("hostname", "server.example.lan"),
        ("os", "Linux 4.15 - 5.19 (92%)"),
        ("os", "Linux 5.4 - 5.15 (96%)"),
        ("service", "22/tcp ssh (OpenSSH 9.6p1 Ubuntu Linux)"),
        ("service", "443/tcp https"),
        ("service", "80/tcp http (nginx 1.24.0)"),
    )


def test_parse_ipv6_uses_fallback_or_known_mac(caplog: pytest.LogCaptureFixture) -> None:
    xml_text = read_fixture("nmap_ipv6.xml")

    with_fallback = nmap.parse(xml_text, SEEN, fallback_mac="02:00:5e:00:00:30")
    assert with_fallback.host_up is True
    assert with_fallback.summary == "1 open port (8080/tcp)"
    assert len(with_fallback.observations) == 1
    obs = with_fallback.observations[0]
    assert obs.mac == "02:00:5e:00:00:30"
    assert obs.address == ipaddress.IPv6Address("2001:db8:0:1::30")
    assert obs.facts == (
        ("device_type", "media device"),
        ("hostname", "player.local"),
        ("service", "8080/tcp http (MediaServer 2.1)"),
    )

    with_known = nmap.parse(xml_text, SEEN, known_macs={ipaddress.IPv6Address("2001:db8:0:1::30"): "02:00:5e:00:00:31"})
    assert len(with_known.observations) == 1
    assert with_known.observations[0].mac == "02:00:5e:00:00:31"

    without_mac = nmap.parse(xml_text, SEEN)
    assert without_mac.host_up is True
    assert without_mac.observations == ()
    assert "no known MAC" in caplog.text


def test_parse_host_up_with_no_open_ports() -> None:
    result = nmap.parse(read_fixture("nmap_no_ports.xml"), SEEN)
    assert result.host_up is True
    assert result.summary == "no open ports"
    assert len(result.observations) == 1
    assert result.observations[0].mac == "02:00:5e:00:00:40"
    assert result.observations[0].facts == ()


def test_parse_host_down() -> None:
    result = nmap.parse(read_fixture("nmap_down.xml"), SEEN)
    assert result.host_up is False
    assert result.summary == "host down"
    assert result.observations == ()


@pytest.mark.parametrize(
    "bad_xml",
    [
        "",
        "not xml",
        "<other/>",
        "<nmaprun><host></nmaprun>",
        '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun/>',
    ],
)
def test_parse_rejects_malformed_or_invalid_xml(bad_xml: str) -> None:
    with pytest.raises(ValueError, match="invalid nmap XML"):
        nmap.parse(bad_xml, SEEN)


def test_parse_force_mac_and_drop_addresses() -> None:
    # nmap_ipv4.xml carries <address addr="02:00:5E:00:00:20" addrtype="mac">;
    # force_mac must override it and drop_addresses must set address=None.
    result = nmap.parse(
        read_fixture("nmap_ipv4.xml"),
        SEEN,
        force_mac="02:00:5e:00:00:01",
        drop_addresses=True,
    )
    assert result.host_up is True
    assert len(result.observations) == 1
    obs = result.observations[0]
    assert obs.mac == "02:00:5e:00:00:01"
    assert obs.address is None
    assert ("service", "22/tcp ssh (OpenSSH 9.6p1 Ubuntu Linux)") in obs.facts


def test_validate_target_rejects_host_sentinel() -> None:
    with pytest.raises(ValueError, match="invalid address"):
        nmap.validate_target(nmap.HOST_TARGET, [ipaddress.ip_network("192.0.2.0/24")])


def test_parse_takes_the_first_mac_and_skips_a_bad_accuracy() -> None:
    result = nmap.parse(
        """<nmaprun><host><status state="up"/>
        <address addr="02:00:5e:00:00:40" addrtype="mac"/>
        <address addr="02:00:5e:00:00:41" addrtype="mac"/>
        <ports><port protocol="tcp" portid="80"><state state="open"/></port></ports>
        <os><osmatch name="Example OS" accuracy="high"/></os>
        </host></nmaprun>""",
        SEEN,
    )
    assert result.summary == "1 open port (80/tcp)"
    (observation,) = result.observations
    assert observation.mac == "02:00:5e:00:00:40"
    assert [key for key, _value in observation.facts] == ["service"]
