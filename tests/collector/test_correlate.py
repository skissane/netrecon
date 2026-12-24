import ipaddress
from datetime import UTC, datetime

import pytest

from netrecon.collector import correlate
from netrecon.collector.ingest import Observation

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR1, ADDR2, UNKNOWN = (ipaddress.ip_address(f"192.0.2.{host}") for host in (1, 2, 99))
MAC1 = "02:00:5e:00:00:01"
MAC2 = "02:00:5e:00:00:02"


def observation(
    mac: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address | None, *facts: tuple[str, str]
) -> Observation:
    return Observation(mac=mac, source="test", seen=SEEN, address=address, facts=facts)


def test_macs_by_address_prefers_the_neighbour_table() -> None:
    known = {ADDR1: MAC2, ADDR2: MAC2}
    neighbours = [observation(MAC1, ADDR1), observation(MAC1, None)]
    assert correlate.macs_by_address(neighbours, known) == {ADDR1: MAC1, ADDR2: MAC2}
    assert known == {ADDR1: MAC2, ADDR2: MAC2}
    assert correlate.macs_by_address([], None) == {}


def test_observe_each(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    replies = [(ADDR1, (("name", "a"),)), (UNKNOWN, ()), (ADDR1, ())]
    assert correlate.observe_each(replies, {ADDR1: MAC1}, source="test", seen=SEEN) == [
        observation(MAC1, ADDR1, ("name", "a")),
        observation(MAC1, ADDR1),
    ]
    assert caplog.messages == ["1 of 3 test replies have no known MAC"]


def test_observe_by_mac_merges_replies(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    replies = [
        ((ADDR1, UNKNOWN), (("name", "b"),)),
        ((UNKNOWN,), (("name", "lost"),)),
        ((ADDR2, ADDR1), (("name", "a"), ("name", "b"))),
    ]
    result = correlate.observe_by_mac(
        replies, {ADDR1: MAC1, ADDR2: MAC1}, source="test", seen=SEEN, label="test records"
    )
    assert result == [observation(MAC1, ADDR1, ("name", "a"), ("name", "b")), observation(MAC1, ADDR2)]
    assert caplog.messages == ["1 of 3 test records have no known MAC"]
