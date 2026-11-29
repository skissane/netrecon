import ipaddress
from datetime import UTC, datetime

import pytest

from netrecon.collector.sources import arp_scan
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def test_parse_fixture() -> None:
    observations = arp_scan.parse(read_fixture("arp_scan.txt"), SEEN)
    # The duplicate reply from 192.0.2.20 is dropped; the two MACs answering
    # for 192.0.2.40 are both kept.
    assert [(o.mac, str(o.address)) for o in observations] == [
        ("02:00:5e:00:00:01", "192.0.2.1"),
        ("02:00:5e:00:00:14", "192.0.2.20"),
        ("00:00:5e:00:53:1e", "192.0.2.30"),
        ("02:00:5e:00:00:1f", "192.0.2.31"),
        ("02:00:5e:00:00:28", "192.0.2.40"),
        ("02:00:5e:00:00:29", "192.0.2.40"),
    ]
    assert all(o.source == "arp-scan" and o.seen == SEEN and o.facts == () for o in observations)


@pytest.mark.parametrize("text", ["", "  \n", "\n\n"])
def test_parse_empty(text: str) -> None:
    assert arp_scan.parse(text, SEEN) == []


def test_parse_uppercase_mac_and_spaces() -> None:
    [observation] = arp_scan.parse(" 192.0.2.5\t02:00:5E:00:00:05 \tSome Vendor\n", SEEN)
    assert observation.mac == "02:00:5e:00:00:05"
    assert observation.address == ipaddress.IPv4Address("192.0.2.5")


def test_parse_skips_unparseable_lines(caplog: pytest.LogCaptureFixture) -> None:
    text = (
        "Interface: eth1, type: EN10MB, MAC: 02:00:5e:00:00:f8, IPv4: 192.0.2.248\n"
        "192.0.2.5\tnot-a-mac\tVendor\n"
        "nonsense\t02:00:5e:00:00:05\tVendor\n"
        "2001:db8::5\t02:00:5e:00:00:05\tVendor\n"
    )
    assert arp_scan.parse(text, SEEN) == []
    assert caplog.text.count("Skipping arp-scan line") == 4


def test_parse_skips_non_unicast_macs() -> None:
    text = "192.0.2.5\tff:ff:ff:ff:ff:ff\t\n192.0.2.6\t01:00:5e:00:00:06\t\n192.0.2.7\t00:00:00:00:00:00\t\n"
    assert arp_scan.parse(text, SEEN) == []


def test_run(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        calls.append((args, timeout))
        return ""

    monkeypatch.setattr(arp_scan, "run_tool", fake_run_tool)
    assert arp_scan.run("eth1", timeout=3) == ""
    assert calls == [(["arp-scan", "--localnet", "--interface", "eth1", "--plain"], 3)]
