import ipaddress
from datetime import UTC, datetime

import pytest

from netrecon.collector.sources import ipv6_sweep
from netrecon.collector.tools import ToolError
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
SOURCE = ipaddress.IPv6Address("2001:db8:0:1::f8")


def addresses(*texts: str) -> set[ipaddress.IPv6Address]:
    return {ipaddress.IPv6Address(text) for text in texts}


def raw_output(*pings: str) -> str:
    """``run``'s output for these ping outputs and the neighbour table fixture."""
    sections = [f"$ ping -6 -n -i 3 -w 2 ff02::1%eth1\n{ping}" for ping in pings]
    sections.append(f"$ ip -j neigh show dev eth1\n{read_fixture('ip_neigh.json')}")
    return "".join(sections)


def test_ping_command() -> None:
    assert ipv6_sweep.ping_command("eth1") == ["ping", "-6", "-n", "-i", "3", "-w", "2", "ff02::1%eth1"]
    assert ipv6_sweep.ping_command("eth1", SOURCE) == [
        *("ping", "-6", "-n", "-i", "3", "-w", "2"),
        *("-I", "2001:db8:0:1::f8", "ff02::1%eth1"),
    ]


def test_parse_replies_fixture() -> None:
    replies = ipv6_sweep.parse_replies(read_fixture("ping_all_nodes.txt"))
    # The first reply (the collector's own) and the DUP! ones, without zones.
    assert replies == addresses("fe80::f8", "fe80::14", "fe80::1", "fe80::99")


def test_parse_replies_from_the_global_address() -> None:
    replies = ipv6_sweep.parse_replies(read_fixture("ping_all_nodes_global.txt"))
    assert replies == addresses("2001:db8:0:1::f8", "2001:db8:0:1::20", "fe80::1")


@pytest.mark.parametrize("text", ["", read_fixture("ping_no_replies.txt")])
def test_parse_replies_none(text: str) -> None:
    assert ipv6_sweep.parse_replies(text) == set()


def test_parse_replies_skips_unparseable_and_ipv4(caplog: pytest.LogCaptureFixture) -> None:
    text = "64 bytes from ::::1: icmp_seq=1 ttl=64 time=1 ms\n64 bytes from 192.0.2.20: icmp_seq=1 ttl=64 time=1 ms\n"
    assert ipv6_sweep.parse_replies(text) == set()
    assert caplog.text.count("Skipping ping reply") == 1


def test_split_sections() -> None:
    text = "ignored\n$ ping a\none\ntwo\n$ ip b\n$ ip c\nthree\n"
    assert ipv6_sweep.split_sections(text) == [("ping a", "one\ntwo\n"), ("ip b", ""), ("ip c", "three\n")]


def test_parse() -> None:
    raw = raw_output(read_fixture("ping_all_nodes.txt"), read_fixture("ping_all_nodes_global.txt"))
    observations = ipv6_sweep.parse(raw, SEEN)
    # Only the replies with a neighbour entry: not the collector's own
    # addresses, nor fe80::99, which has none.
    assert [(o.mac, str(o.address)) for o in observations] == [
        ("02:00:5e:00:00:14", "2001:db8:0:1::20"),
        ("02:00:5e:00:00:14", "fe80::14"),
        ("02:00:5e:00:00:01", "fe80::1"),
    ]
    assert all(o.source == "ipv6_sweep" and o.seen == SEEN for o in observations)


def test_parse_logs_replies_without_neighbour_entries(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    ipv6_sweep.parse(raw_output(read_fixture("ping_all_nodes.txt")), SEEN)
    assert "2 of 4 addresses that replied have no neighbour entry" in caplog.text


@pytest.mark.parametrize("raw", ["", raw_output(read_fixture("ping_no_replies.txt"))])
def test_parse_nothing_replied(raw: str) -> None:
    assert ipv6_sweep.parse(raw, SEEN) == []


def test_run(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    outputs = iter([read_fixture("ping_all_nodes.txt"), "no newline", "[]"])

    def fake_run_tool(args: list[str], *, timeout: float, ok_returncodes: tuple[int, ...]) -> str:
        calls.append((args[0], args[-1], timeout, ok_returncodes))
        return next(outputs)

    monkeypatch.setattr(ipv6_sweep, "run_tool", fake_run_tool)
    raw = ipv6_sweep.run("eth1", SOURCE, timeout=5)
    assert calls == [
        ("ping", "ff02::1%eth1", 5, (0, 1)),
        ("ping", "ff02::1%eth1", 5, (0, 1)),
        ("ip", "eth1", 5, (0,)),
    ]
    assert [command for command, _ in ipv6_sweep.split_sections(raw)] == [
        "ping -6 -n -i 3 -w 2 ff02::1%eth1",
        "ping -6 -n -i 3 -w 2 -I 2001:db8:0:1::f8 ff02::1%eth1",
        "ip -j neigh show dev eth1",
    ]
    assert "\nno newline\n$ ip" in raw
    assert raw.endswith("[]\n")


def test_run_without_a_global_address(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run_tool(args: list[str], *, timeout: float, ok_returncodes: tuple[int, ...]) -> str:
        calls.append(args)
        return ""

    monkeypatch.setattr(ipv6_sweep, "run_tool", fake_run_tool)
    assert ipv6_sweep.run("eth1", None) == "$ ping -6 -n -i 3 -w 2 ff02::1%eth1\n$ ip -j neigh show dev eth1\n"
    assert [args[0] for args in calls] == ["ping", "ip"]


def test_run_fails_when_a_tool_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(args: list[str], *, timeout: float, ok_returncodes: tuple[int, ...]) -> str:
        raise ToolError("ping exited with status 2: bad interface")

    monkeypatch.setattr(ipv6_sweep, "run_tool", fail)
    with pytest.raises(ToolError, match="bad interface"):
        ipv6_sweep.run("eth1", None)


def test_parse_ignores_other_sections() -> None:
    raw = "$ \n64 bytes from fe80::14: icmp_seq=1\n$ echo hi\n64 bytes from fe80::14: icmp_seq=1\n" + raw_output("")
    assert ipv6_sweep.parse(raw, SEEN) == []
