import ipaddress
import socket
import time

import pytest

from netrecon.collector import lan, probing

LINK = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(ipaddress.ip_interface("192.0.2.248/24"), ipaddress.ip_interface("2001:db8::1/64")),
)


def test_ipv4_targets(caplog: pytest.LogCaptureFixture) -> None:
    targets = [
        ipaddress.IPv4Address(text)
        for text in (
            "192.0.2.40",
            "192.0.2.40",  # duplicate
            "192.0.2.248",  # own address
            "192.0.2.255",  # broadcast
            "192.0.2.0",  # network
            "198.51.100.1",  # outside the subnet
            "192.0.2.41",
        )
    ]
    expected = [ipaddress.IPv4Address("192.0.2.40"), ipaddress.IPv4Address("192.0.2.41")]
    assert probing.ipv4_targets(LINK, targets, limit=2, label="test") == expected
    assert not caplog.records

    targets.append(ipaddress.IPv4Address("192.0.2.42"))
    assert probing.ipv4_targets(LINK, targets, limit=2, label="test") == expected
    assert "test: more than 2 targets" in caplog.text


def test_ipv4_address() -> None:
    assert probing.ipv4_address(LINK) == ipaddress.IPv4Address("192.0.2.248")
    assert probing.ipv4_address(lan.Link(name="eth1", mac=None, addresses=LINK.addresses[1:])) is None


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("  \n", ""),
        ("not json", "Skipping test output: invalid JSON"),
        ("[]", "Skipping test output: expected a JSON object"),
        ('{"replies": {}}', "Skipping test output: 'replies' is not a list"),
        ('{"replies": [1], "names": []}', "Skipping test output: 'names' is not an object"),
    ],
)
def test_load_output_malformed(text: str, message: str, caplog: pytest.LogCaptureFixture) -> None:
    assert probing.load_output(text, "test", {"replies": list, "names": dict}) == {"replies": [], "names": {}}
    assert caplog.messages == ([message] if message else [])


def test_load_output_fills_missing_fields() -> None:
    loaded = probing.load_output('{"replies": [1], "host": 2}', "test", {"replies": list, "names": dict})
    assert loaded == {"replies": [1], "names": {}, "host": 2}


def test_parse_ip() -> None:
    assert probing.parse_ip(" 2001:db8::1 ") == ipaddress.IPv6Address("2001:db8::1")
    assert probing.parse_ipv4("192.0.2.1") == ipaddress.IPv4Address("192.0.2.1")
    assert probing.parse_ipv4("2001:db8::1") is None
    assert probing.parse_ip("nonsense") is None
    assert probing.parse_ip(1) is None


def test_probe_all_keeps_target_order_and_drops_silent_targets() -> None:
    first, silent, last = (ipaddress.IPv4Address(f"192.0.2.{host}") for host in (1, 2, 3))

    def probe(target: ipaddress.IPv4Address) -> str | None:
        if target == first:
            time.sleep(0.05)
        return None if target == silent else str(target)

    replies = probing.probe_all(probe, [first, silent, last], max_workers=3, name="test")
    assert replies == [(first, "192.0.2.1"), (last, "192.0.2.3")]


def test_recv_exact() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        deadline = time.monotonic() + 5
        probing.send(theirs, b"abcdef", deadline)
        assert probing.recv_exact(ours, 4, deadline) == b"abcd"
        with pytest.raises(TimeoutError):
            probing.recv_exact(ours, 4, time.monotonic() + 0.05)
        with pytest.raises(TimeoutError):
            probing.send(ours, b"late", time.monotonic() - 1)
        theirs.close()
        with pytest.raises(probing.ProtocolError, match="closed mid-message"):
            probing.recv_exact(ours, 4, deadline)
