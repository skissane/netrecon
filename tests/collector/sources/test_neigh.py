import ipaddress
from datetime import UTC, datetime

import pytest

from netrecon.collector import tools
from netrecon.collector.sources import neigh
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def test_parse_fixture() -> None:
    observations = neigh.parse(read_fixture("ip_neigh.json"), SEEN)
    assert [(o.mac, str(o.address)) for o in observations] == [
        ("02:00:5e:00:00:01", "192.0.2.1"),
        ("02:00:5e:00:00:14", "192.0.2.20"),
        ("02:00:5e:00:00:14", "2001:db8:0:1::20"),
        ("02:00:5e:00:00:14", "fe80::14"),
        ("02:00:5e:00:00:14", "fd00:db8::14"),
        ("02:00:5e:00:00:01", "fe80::1"),
    ]
    assert all(o.source == "neigh" and o.seen == SEEN for o in observations)


def test_parse_fixture_without_stale() -> None:
    observations = neigh.parse(read_fixture("ip_neigh.json"), SEEN, include_stale=False)
    assert [(o.mac, str(o.address)) for o in observations] == [
        ("02:00:5e:00:00:01", "192.0.2.1"),
        ("02:00:5e:00:00:14", "2001:db8:0:1::20"),
        ("02:00:5e:00:00:14", "fd00:db8::14"),
        ("02:00:5e:00:00:01", "fe80::1"),
    ]


def test_parse_string_stale_state_without_stale() -> None:
    text = '[{"dst": "192.0.2.5", "lladdr": "02:00:5e:00:00:05", "state": "STALE"}]'
    assert neigh.parse(text, SEEN, include_stale=False) == []


@pytest.mark.parametrize("text", ["", "  \n", "[]"])
def test_parse_empty(text: str) -> None:
    assert neigh.parse(text, SEEN) == []


def test_parse_string_state_and_uppercase_mac() -> None:
    text = '[{"dst": "192.0.2.5", "lladdr": "02:00:5E:00:00:05", "state": "STALE"}]'
    [observation] = neigh.parse(text, SEEN)
    assert observation.mac == "02:00:5e:00:00:05"
    assert observation.address == ipaddress.ip_address("192.0.2.5")


def test_parse_skips_unparseable_entries(caplog: pytest.LogCaptureFixture) -> None:
    text = (
        '[{"dst": "192.0.2.5", "lladdr": "not-a-mac", "state": ["STALE"]},'
        ' {"dst": "nonsense", "lladdr": "02:00:5e:00:00:05", "state": ["STALE"]},'
        ' {"lladdr": "02:00:5e:00:00:05", "state": ["STALE"]}]'
    )
    assert neigh.parse(text, SEEN) == []
    assert caplog.text.count("Skipping neighbour entry") == 2


def test_run(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        calls.append((args, timeout))
        return "[]"

    monkeypatch.setattr(neigh, "run_tool", fake_run_tool)
    assert neigh.run("eth1", timeout=3) == "[]"
    assert calls == [(["ip", "-j", "neigh", "show", "dev", "eth1"], 3)]


def test_run_tool_success() -> None:
    assert tools.run_tool(["sh", "-c", "echo hello"], timeout=10) == "hello\n"


def test_run_tool_failure() -> None:
    with pytest.raises(tools.ToolError, match="exited with status 3: oops"):
        tools.run_tool(["sh", "-c", "echo oops >&2; exit 3"], timeout=10)


def test_run_tool_missing() -> None:
    with pytest.raises(tools.ToolError, match="not found"):
        tools.run_tool(["netrecon-no-such-tool"], timeout=10)


def test_run_tool_timeout() -> None:
    with pytest.raises(tools.ToolError, match="timed out"):
        tools.run_tool(["sleep", "5"], timeout=0.1)


def test_run_tool_accepts_other_statuses() -> None:
    assert tools.run_tool(["sh", "-c", "echo partial; exit 1"], timeout=10, ok_returncodes=(0, 1)) == "partial\n"
