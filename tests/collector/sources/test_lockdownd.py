import base64
import ipaddress
import json
import plistlib
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from netrecon.collector import lan
from netrecon.collector.sources import lockdownd, neigh
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR = ipaddress.IPv4Address("192.0.2.40")
QUERY_TYPE = {"Request": "QueryType", "Type": lockdownd.LOCKDOWN_TYPE}
VALUES = {
    "CPUArchitecture": "arm64e",
    "DeviceName": "Example iPhone",
    "HardwareModel": "X00AP",
    "ProductName": "iPhone OS",
    "ProductType": "iPhone17,5",
    "ProductVersion": "26.5.2",
    "SupportedDeviceFamilies": [1],
}


def xml(payload: dict[str, Any]) -> bytes:
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML)


def test_encode_message() -> None:
    message = lockdownd.request("QueryType")
    (length,) = struct.unpack(">I", message[:4])
    assert length == len(message) - 4
    assert plistlib.loads(message[4:]) == {"Label": "netrecon", "Request": "QueryType"}


def test_decode_plist() -> None:
    assert lockdownd.decode_plist(xml(QUERY_TYPE)) == QUERY_TYPE
    assert lockdownd.decode_plist(plistlib.dumps(QUERY_TYPE, fmt=plistlib.FMT_BINARY)) == QUERY_TYPE
    assert lockdownd.decode_plist(plistlib.dumps(["not", "a", "dict"])) is None
    assert lockdownd.decode_plist(b"HTTP/1.1 400 Bad Request\r\n\r\n") is None
    assert lockdownd.decode_plist(b"bplist00\xff\xff") is None


def test_decode_plist_refuses_entities() -> None:
    data = (
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY x "boom">]>'
        b'<plist version="1.0"><dict><key>Type</key><string>&x;</string></dict></plist>'
    )
    assert lockdownd.decode_plist(data) is None


def test_response_facts() -> None:
    assert lockdownd.response_facts(VALUES) == (
        ("cpu_architecture", "arm64e"),
        ("friendly_name", "Example iPhone"),
        ("hardware_model", "X00AP"),
        ("model", "iPhone17,5"),
        ("os", "iPhone OS 26.5.2"),
        ("service", lockdownd.LOCKDOWN_TYPE),
    )


def test_response_facts_skips_odd_values() -> None:
    values = {"DeviceName": "bad\nname", "ProductType": 17, "HardwareModel": " ", "ProductVersion": "x" * 300}
    assert lockdownd.response_facts(values) == (("service", lockdownd.LOCKDOWN_TYPE),)
    assert ("os", "26.5") in lockdownd.response_facts({"ProductVersion": "26.5"})


def test_parse_reply() -> None:
    response = lockdownd.parse_reply(ADDR, xml(QUERY_TYPE), xml({"Request": "GetValue", "Value": VALUES}))
    assert response == lockdownd.LockdownResponse(ADDR, VALUES)
    refused = lockdownd.parse_reply(ADDR, xml(QUERY_TYPE), xml({"Request": "GetValue", "Error": "MissingValue"}))
    assert refused == lockdownd.LockdownResponse(ADDR, {})
    assert lockdownd.parse_reply(ADDR, xml(QUERY_TYPE), None) == lockdownd.LockdownResponse(ADDR, {})
    assert lockdownd.parse_reply(ADDR, xml({"Type": "com.example.other"}), None) is None


def test_parse_fixture() -> None:
    observations = lockdownd.parse(read_fixture("lockdownd.json"), SEEN)
    by_mac = {obs.mac: obs for obs in observations}
    # 192.0.2.99 has no known MAC.
    assert sorted(by_mac) == ["02:00:5e:00:00:28", "02:00:5e:00:00:29", "02:00:5e:00:00:2a"]
    phone = by_mac["02:00:5e:00:00:28"]
    assert (phone.source, phone.seen, phone.address) == ("lockdownd", SEEN, ADDR)
    assert ("friendly_name", "Example iPhone") in phone.facts
    assert ("model", "iPhone17,5") in phone.facts
    assert by_mac["02:00:5e:00:00:29"].facts == (("service", lockdownd.LOCKDOWN_TYPE),)
    assert by_mac["02:00:5e:00:00:2a"].facts == (("service", lockdownd.LOCKDOWN_TYPE),)


def test_parse_uses_known_macs() -> None:
    known = {ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63"}
    observations = lockdownd.parse(read_fixture("lockdownd.json"), SEEN, known)
    ipad = next(obs for obs in observations if obs.mac == "02:00:5e:00:00:63")
    assert ("model", "iPad16,3") in ipad.facts


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        '{"replies": {}}',
        '{"replies": [1, {"address": "nonsense", "query_type": ""}, {"address": "192.0.2.40", "query_type": "!"}]}',
    ],
)
def test_parse_malformed(text: str) -> None:
    assert lockdownd.parse(text, SEEN) == []


def link(*addresses: str) -> lan.Link:
    return lan.Link(name="lo", mac=None, addresses=tuple(ipaddress.ip_interface(a) for a in addresses))


def test_filter_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    interface = link("192.0.2.248/24", "2001:db8::1/64")
    targets = [ipaddress.IPv4Address(a) for a in ("192.0.2.40", "192.0.2.40", "192.0.2.248", "192.0.2.255")]
    targets += [ipaddress.IPv4Address(a) for a in ("192.0.2.0", "198.51.100.1", "192.0.2.41", "192.0.2.42")]
    monkeypatch.setattr(lockdownd, "MAX_TARGETS", 2)
    assert lockdownd._filter_targets(interface, targets) == [
        ipaddress.IPv4Address("192.0.2.40"),
        ipaddress.IPv4Address("192.0.2.41"),
    ]


Handler = Callable[[socket.socket], None]


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[Handler], ipaddress.IPv4Address]]:
    """Start a one-connection TCP server on loopback that runs a handler, and
    point the source at its port."""
    listeners: list[socket.socket] = []
    threads: list[threading.Thread] = []

    def start(handler: Handler) -> ipaddress.IPv4Address:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.2", 0))
        listener.listen(1)
        listeners.append(listener)
        monkeypatch.setattr(lockdownd, "LOCKDOWND_PORT", listener.getsockname()[1])

        def serve() -> None:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    handler(conn)
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        threads.append(thread)
        return ipaddress.IPv4Address("127.0.0.2")

    yield start
    for listener in listeners:
        listener.close()
    for thread in threads:
        thread.join(5)


def read_request(conn: socket.socket) -> dict[str, Any]:
    (length,) = struct.unpack(">I", conn.recv(4, socket.MSG_WAITALL))
    request: dict[str, Any] = plistlib.loads(conn.recv(length, socket.MSG_WAITALL))
    return request


def reply(conn: socket.socket, payload: dict[str, Any]) -> None:
    data = xml(payload)
    conn.sendall(struct.pack(">I", len(data)) + data)


def lockdown(conn: socket.socket) -> None:
    assert read_request(conn)["Request"] == "QueryType"
    reply(conn, QUERY_TYPE)
    assert read_request(conn)["Request"] == "GetValue"
    reply(conn, {"Request": "GetValue", "Value": VALUES})


def test_probe(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    address = server(lockdown)
    result = lockdownd.probe(address, time.monotonic() + 5)
    assert result is not None
    query_type, get_value = result
    assert plistlib.loads(query_type) == QUERY_TYPE
    assert get_value is not None
    assert plistlib.loads(get_value)["Value"] == VALUES


def test_probe_other_service(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def other(conn: socket.socket) -> None:
        read_request(conn)
        reply(conn, {"Type": "com.example.other"})

    assert lockdownd.probe(server(other), time.monotonic() + 5) is None


def test_probe_get_value_closed(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def close_after_query_type(conn: socket.socket) -> None:
        read_request(conn)
        reply(conn, QUERY_TYPE)

    result = lockdownd.probe(server(close_after_query_type), time.monotonic() + 5)
    assert result is not None
    assert result[1] is None


def test_probe_refuses_huge_reply(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def huge(conn: socket.socket) -> None:
        read_request(conn)
        conn.sendall(struct.pack(">I", lockdownd.MAX_REPLY_BYTES + 1))

    assert lockdownd.probe(server(huge), time.monotonic() + 5) is None


def test_probe_stops_trickling_peer(
    server: Callable[[Handler], ipaddress.IPv4Address], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lockdownd, "HOST_TIMEOUT", 0.5)
    done = threading.Event()

    def trickle(conn: socket.socket) -> None:
        read_request(conn)
        conn.sendall(struct.pack(">I", 1000))
        while not done.wait(0.1):
            conn.sendall(b" ")

    started = time.monotonic()
    try:
        assert lockdownd.probe(server(trickle), started + 5) is None
    finally:
        done.set()
    assert time.monotonic() - started < 2


def test_probe_connection_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unused:
        unused.bind(("127.0.0.2", 0))
        monkeypatch.setattr(lockdownd, "LOCKDOWND_PORT", unused.getsockname()[1])
    assert lockdownd.probe(ipaddress.IPv4Address("127.0.0.2"), time.monotonic() + 5) is None


def test_probe_after_deadline() -> None:
    assert lockdownd.probe(ADDR, time.monotonic() - 1) is None


def test_query(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    address = server(lockdown)
    results = lockdownd.query(link("127.0.0.1/8"), [address], timeout=5)
    assert [result[0] for result in results] == [address]
    assert lockdownd.query(link("2001:db8::1/64"), [address], timeout=5) == []
    assert lockdownd.query(link("192.0.2.248/24"), [address], timeout=5) == []


def test_run(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[ipaddress.IPv4Address], float]] = []

    def fake_query(
        interface: lan.Link, targets: list[ipaddress.IPv4Address], *, timeout: float
    ) -> list[tuple[ipaddress.IPv4Address, bytes, bytes | None]]:
        calls.append((list(targets), timeout))
        return [(ADDR, xml(QUERY_TYPE), xml({"Value": VALUES})), (ipaddress.IPv4Address("192.0.2.41"), b"x", None)]

    monkeypatch.setattr(lockdownd, "query", fake_query)
    monkeypatch.setattr(
        neigh, "run", lambda name, *, timeout: json.dumps([{"dst": "192.0.2.40", "lladdr": "02:00:5e:00:00:28"}])
    )
    text = lockdownd.run(link("192.0.2.248/24"), [ADDR], timeout=30)
    assert calls == [([ADDR], lockdownd._PROBE_WINDOW)]
    payload = json.loads(text)
    assert payload["replies"][1] == {
        "address": "192.0.2.41",
        "query_type": base64.b64encode(b"x").decode(),
        "get_value": None,
    }
    [observation] = lockdownd.parse(text, SEEN)
    assert ("friendly_name", "Example iPhone") in observation.facts
