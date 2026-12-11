import base64
import ipaddress
import json
import selectors
import socket
import struct
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest

from netrecon.collector import lan
from netrecon.collector.sources import neigh, netbios
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR4 = ipaddress.IPv4Address("192.0.2.20")


def _build_nbstat_response(
    *,
    trn_id: int = 0x1234,
    flags: int = 0x8400,
    qdcount: int = 0,
    entries: Sequence[tuple[bytes, int, int]] = (),
    unit_id: str | None = "02:00:5e:00:00:14",
    compressed_rr_name: bool = False,
    prefix_non_nbstat_rr: bool = False,
) -> bytes:
    """Build a synthetic RFC 1002 NBSTAT response packet."""
    ancount = 1 + int(prefix_non_nbstat_rr)
    header = struct.pack("!HHHHHH", trn_id, flags, qdcount, ancount, 0, 0)
    question = b""
    if qdcount:
        q = netbios.encode_netbios_name(b"*" + b"\x00" * 15) + struct.pack(
            "!HH", netbios.NBSTAT_TYPE, netbios.NBSTAT_CLASS
        )
        question = q * qdcount

    extra_rr = b""
    if prefix_non_nbstat_rr:
        extra_rr = (
            netbios.encode_netbios_name(b"*" + b"\x00" * 15)
            + struct.pack("!HHIH", 0x0020, netbios.NBSTAT_CLASS, 0, 6)
            + b"\x00\x00\xc0\x00\x02\x14"
        )

    rr_name = b"\xc0\x0c" if compressed_rr_name else netbios.encode_netbios_name(b"*" + b"\x00" * 15)
    body = bytearray([len(entries)])
    for raw_name, suffix, name_flags in entries:
        body.extend(raw_name.ljust(15, b" ")[:15])
        body.append(suffix)
        body.extend(struct.pack("!H", name_flags))
    if unit_id is not None:
        body.extend(bytes.fromhex(unit_id.replace(":", "")))

    rr_head = struct.pack("!HHIH", netbios.NBSTAT_TYPE, netbios.NBSTAT_CLASS, 0, len(body))
    return header + question + extra_rr + rr_name + rr_head + bytes(body)


def test_encode_netbios_name() -> None:
    encoded = netbios.encode_netbios_name(b"*" + b"\x00" * 15)
    assert len(encoded) == 34
    assert encoded == b"\x20CK" + b"A" * 30 + b"\x00"


def test_encode_netbios_name_rejects_wrong_length() -> None:
    with pytest.raises(ValueError, match="exactly 16 bytes"):
        netbios.encode_netbios_name(b"SHORT")


def test_build_nbstat_query() -> None:
    packet = netbios.build_nbstat_query(0xABCD)
    assert len(packet) == 50
    assert struct.unpack_from("!HHHHHH", packet, 0) == (0xABCD, 0x0000, 1, 0, 0, 0)
    assert packet[12:46] == b"\x20CK" + b"A" * 30 + b"\x00"
    assert struct.unpack_from("!HH", packet, 46) == (netbios.NBSTAT_TYPE, netbios.NBSTAT_CLASS)


@pytest.mark.parametrize("trn_id", [-1, 0x10000])
def test_build_nbstat_query_rejects_invalid_trn_id(trn_id: int) -> None:
    with pytest.raises(ValueError, match="Transaction ID"):
        netbios.build_nbstat_query(trn_id)


def test_parse_nbstat_response_windows() -> None:
    packet = _build_nbstat_response(
        trn_id=0x2233,
        entries=[
            (b"DESKTOP-LAB", 0x00, 0x0400),
            (b"WORKGROUP", 0x00, 0x8400),
            (b"DESKTOP-LAB", 0x20, 0x0400),
        ],
        unit_id="02:00:5e:00:00:14",
    )
    parsed = netbios.parse_nbstat_response(packet, ADDR4)
    assert parsed == netbios.NetbiosResponse(
        address=ADDR4,
        trn_id=0x2233,
        names=(
            netbios.NetbiosName("DESKTOP-LAB", 0x00, False, 0x0400),
            netbios.NetbiosName("WORKGROUP", 0x00, True, 0x8400),
            netbios.NetbiosName("DESKTOP-LAB", 0x20, False, 0x0400),
        ),
    )


@pytest.mark.parametrize("unit_id", ["02:00:5e:00:00:14", "00:00:00:00:00:00", None])
def test_parse_nbstat_response_with_or_without_statistics(unit_id: str | None) -> None:
    packet = _build_nbstat_response(entries=[(b"FILESERVER", 0x00, 0x0400)], unit_id=unit_id)
    parsed = netbios.parse_nbstat_response(packet, ADDR4)
    assert parsed is not None
    assert parsed.names == (netbios.NetbiosName("FILESERVER", 0x00, False, 0x0400),)


def test_parse_nbstat_response_with_question_compressed_name_and_multiple_rrs() -> None:
    packet = _build_nbstat_response(
        trn_id=0x4455,
        qdcount=1,
        entries=[(b"WORKSTATION", 0x00, 0x0400)],
        unit_id="02:00:5e:00:00:22",
        compressed_rr_name=True,
        prefix_non_nbstat_rr=True,
    )
    parsed = netbios.parse_nbstat_response(packet, ADDR4)
    assert parsed is not None
    assert parsed.trn_id == 0x4455
    assert parsed.names == (netbios.NetbiosName("WORKSTATION", 0x00, False, 0x0400),)


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"\x00" * 11,
        # Query bit (response flag unset).
        _build_nbstat_response(flags=0x0000, entries=[(b"HOST", 0x00, 0x0400)]),
        # Non-zero RCODE (format error).
        _build_nbstat_response(flags=0x8401, entries=[(b"HOST", 0x00, 0x0400)]),
        # Zero answers.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 0, 0, 0),
        # Truncated question.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 1, 1, 0, 0) + b"\x05abc",
        # Reserved DNS label type (0x40).
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + b"\x40\x00",
        # Truncated compression pointer.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + b"\xc0",
        # Truncated RR header.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + b"\x00" + b"\x00" * 5,
        # RDATA extends beyond packet.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + b"\x00" + struct.pack("!HHIH", 0x0021, 0x0001, 0, 50),
        # Empty NBSTAT RDATA.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + b"\x00" + struct.pack("!HHIH", 0x0021, 0x0001, 0, 0),
        # Name table truncated (claims 2 names, only 1 byte of data).
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0)
        + b"\x00"
        + struct.pack("!HHIH", 0x0021, 0x0001, 0, 2)
        + b"\x02\x00",
        # Only non-NBSTAT RR present.
        struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0)
        + b"\x00"
        + struct.pack("!HHIH", 0x0020, 0x0001, 0, 4)
        + b"\x01\x02\x03\x04",
    ],
)
def test_parse_nbstat_response_rejects_malformed(packet: bytes) -> None:
    assert netbios.parse_nbstat_response(packet, ADDR4) is None


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        # Deduplicates <00> and <20> case-insensitively, prefers <00> group over <1E>,
        # and ignores <1D>, <03>, __MSBROWSE__, deregistering, conflicting, and empty names.
        (
            (
                netbios.NetbiosName("DESKTOP-LAB", 0x00, False, 0x0400),
                netbios.NetbiosName("desktop-lab", 0x20, False, 0x0400),
                netbios.NetbiosName("WORKGROUP", 0x00, True, 0x8400),
                netbios.NetbiosName("FALLBACKWG", 0x1E, True, 0x8400),
                netbios.NetbiosName("WORKGROUP", 0x1D, False, 0x0400),
                netbios.NetbiosName("ALICE", 0x03, False, 0x0400),
                netbios.NetbiosName("\x01\x02__MSBROWSE__\x02", 0x01, True, 0x8400),
                netbios.NetbiosName("DEREG-HOST", 0x00, False, netbios.NAME_FLAG_DEREGISTER),
                netbios.NetbiosName("CONFLICT-HOST", 0x00, False, netbios.NAME_FLAG_CONFLICT),
                netbios.NetbiosName("", 0x00, False, 0x0400),
            ),
            (("hostname", "DESKTOP-LAB"), ("workgroup", "WORKGROUP")),
        ),
        # Falls back to <1E> group name when <00> group is absent.
        (
            (
                netbios.NetbiosName("FILESERVER", 0x20, False, 0x0400),
                netbios.NetbiosName("HOMELAN", 0x1E, True, 0x8400),
            ),
            (("hostname", "FILESERVER"), ("workgroup", "HOMELAN")),
        ),
        ((), ()),
    ],
)
def test_response_facts(names: tuple[netbios.NetbiosName, ...], expected: tuple[tuple[str, str], ...]) -> None:
    response = netbios.NetbiosResponse(address=ADDR4, trn_id=1, names=names)
    assert netbios.response_facts(response) == expected


def test_parse_fixture(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    observations = netbios.parse(read_fixture("netbios.json"), SEEN)
    assert [(o.mac, str(o.address), o.facts) for o in observations] == [
        ("02:00:5e:00:00:14", "192.0.2.20", (("hostname", "DESKTOP-LAB"), ("workgroup", "WORKGROUP"))),
        ("02:00:5e:00:00:19", "192.0.2.25", (("hostname", "FILESERVER"), ("workgroup", "HOMELAN"))),
    ]
    assert all(o.source == "netbios" and o.seen == SEEN for o in observations)
    # 192.0.2.30's UNIT_ID (02:00:5e:00:00:1e) is not used as its MAC.
    assert "2 of 4 NetBIOS responses have no known MAC" in caplog.text


def test_parse_mac_precedence(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    known = {
        # Maps addresses with no neighbour entry.
        ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63",
        ipaddress.ip_address("192.0.2.30"): "02:00:5e:00:00:aa",
        # Neighbour table (02:00:5e:00:00:19) wins over known.
        ipaddress.ip_address("192.0.2.25"): "02:00:5e:00:00:ff",
    }
    observations = netbios.parse(read_fixture("netbios.json"), SEEN, known)
    by_address = {str(o.address): o for o in observations}
    assert by_address["192.0.2.99"].mac == "02:00:5e:00:00:63"
    assert by_address["192.0.2.99"].facts == (("hostname", "UNMAPPED-BOX"), ("workgroup", "OFFICE"))
    assert by_address["192.0.2.30"].mac == "02:00:5e:00:00:aa"
    assert by_address["192.0.2.25"].mac == "02:00:5e:00:00:19"
    assert "no known MAC" not in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \n",
        "not json",
        "[]",
        '{"responses": {}}',
        '{"neighbours": {}}',
    ],
)
def test_parse_empty_or_malformed_top_level(text: str) -> None:
    assert netbios.parse(text, SEEN) == []


def test_parse_skips_malformed_entries(caplog: pytest.LogCaptureFixture) -> None:
    good_packet = base64.b64encode(
        _build_nbstat_response(entries=[(b"GOODHOST", 0x00, 0x0400)], unit_id="02:00:5e:00:00:14")
    ).decode("ascii")
    payload = {
        "responses": [
            "not-a-dict",
            {"address": 123, "packet": good_packet},
            {"address": "2001:db8::1", "packet": good_packet},
            {"address": "192.0.2.21", "packet": "!!!not-base64!!!"},
            {"address": "192.0.2.22", "packet": base64.b64encode(b"short").decode("ascii")},
            {"address": "192.0.2.20", "packet": good_packet},
        ],
        "neighbours": [{"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}],
    }
    [observation] = netbios.parse(json.dumps(payload), SEEN)
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.facts == (("hostname", "GOODHOST"),)
    assert "Skipping malformed NetBIOS response" in caplog.text
    assert "Skipping unparseable NetBIOS responder address" in caplog.text
    assert "invalid base64 packet" in caplog.text


def test_query_ipv6_only_or_empty_targets() -> None:
    ipv6_only = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("2001:db8:0:1::f8/64"),),
    )
    assert netbios.query(ipv6_only, [ADDR4]) == []

    ipv4_link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    assert netbios.query(ipv4_link, []) == []


def test_query_filters_targets_matches_trn_id_and_exits_early(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    created: list[Any] = []
    selector_calls = 0

    class FakeSocket:
        def __init__(self, family: int, sock_type: int, proto: int) -> None:
            self.family = family
            self.bound: Any = None
            self.sent: list[tuple[bytes, tuple[str, int]]] = []
            self.closed = False
            self.replies: list[tuple[bytes, tuple[str, int]]] = []
            created.append(self)

        def bind(self, address: Any) -> None:
            self.bound = address

        def setblocking(self, _flag: bool) -> None:
            pass

        def settimeout(self, _timeout: float | None) -> None:
            pass

        def sendto(self, data: bytes, address: tuple[str, int]) -> int:
            if address[0] == "192.0.2.22":
                raise OSError("network unreachable")
            self.sent.append((data, address))
            (trn_id,) = struct.unpack_from("!H", data, 0)
            if address[0] == "192.0.2.20":
                # First deliver a spoofed reply (wrong trn_id), an unexpected sender,
                # a short packet, and finally the real matching reply.
                self.replies.append((_build_nbstat_response(trn_id=trn_id ^ 1), ("192.0.2.20", 137)))
                self.replies.append((_build_nbstat_response(trn_id=trn_id), ("192.0.2.99", 137)))
                self.replies.append((b"\x00", ("192.0.2.20", 137)))
                self.replies.append(
                    (
                        _build_nbstat_response(trn_id=trn_id, entries=[(b"HOST-20", 0x00, 0x0400)]),
                        ("192.0.2.20", 137),
                    )
                )
            return len(data)

        def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
            return self.replies.pop(0)

        def close(self) -> None:
            self.closed = True

        def __enter__(self) -> FakeSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            self.close()

    class FakeSelector:
        def __init__(self) -> None:
            self.sock: FakeSocket | None = None

        def register(self, fileobj: FakeSocket, _events: int) -> None:
            self.sock = fileobj

        def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
            nonlocal selector_calls
            selector_calls += 1
            assert self.sock is not None
            if self.sock.replies:
                return [(type("Key", (), {"fileobj": self.sock})(), selectors.EVENT_READ)]
            return []

        def __enter__(self) -> FakeSelector:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    monkeypatch.setattr(socket, "socket", FakeSocket)
    monkeypatch.setattr(selectors, "DefaultSelector", FakeSelector)

    targets = [
        ipaddress.IPv4Address("192.0.2.248"),  # collector's own IP (excluded)
        ipaddress.IPv4Address("192.0.2.0"),  # network address (excluded)
        ipaddress.IPv4Address("192.0.2.255"),  # broadcast address (excluded)
        ipaddress.IPv4Address("198.51.100.10"),  # out of subnet (excluded)
        ipaddress.IPv4Address("192.0.2.20"),  # valid
        ipaddress.IPv4Address("192.0.2.20"),  # duplicate (excluded)
        ipaddress.IPv4Address("192.0.2.22"),  # sendto raises OSError
    ]
    responses = netbios.query(link, targets, timeout=2.0)
    assert len(responses) == 1
    assert responses[0][0] == ipaddress.IPv4Address("192.0.2.20")
    assert len(created) == 1
    assert created[0].bound == ("192.0.2.248", 0)
    assert [addr for _data, addr in created[0].sent] == [("192.0.2.20", 137)]
    assert created[0].closed
    assert "1 of 2 queries not sent" in caplog.text
    # Loop exited as soon as the single pending target replied (4 replies drained, no extra idle wait).
    assert selector_calls == 4


def test_query_stops_sending_at_send_timeout(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    sent: list[str] = []
    timeouts: list[float | None] = []

    class FullSocket:
        def __init__(self, *_args: object) -> None:
            pass

        def bind(self, _address: object) -> None:
            pass

        def settimeout(self, timeout: float | None) -> None:
            timeouts.append(timeout)

        def sendto(self, data: bytes, address: tuple[str, int]) -> int:
            sent.append(address[0])
            raise TimeoutError

        def __enter__(self) -> FullSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    monkeypatch.setattr(socket, "socket", FullSocket)
    targets = [ipaddress.IPv4Address(f"192.0.2.{i}") for i in range(10, 13)]
    # The deadline passes while waiting on a full send buffer.
    ticks = iter([0.0, 0.5])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    assert netbios.query(link, targets, timeout=2.0) == []
    assert sent == ["192.0.2.10"]
    assert timeouts == [1.5]
    assert "3 of 3 queries not sent" in caplog.text


def test_filter_targets_caps_at_max_targets(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    monkeypatch.setattr(netbios, "MAX_TARGETS", 3)
    targets = [ipaddress.IPv4Address(f"192.0.2.{i}") for i in range(10, 20)]
    filtered = netbios._filter_targets(link, targets)
    assert filtered == [
        ipaddress.IPv4Address("192.0.2.10"),
        ipaddress.IPv4Address("192.0.2.11"),
        ipaddress.IPv4Address("192.0.2.12"),
    ]
    assert "more than 3 targets" in caplog.text


def test_run_round_trip_and_timeout_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    reply = _build_nbstat_response(
        entries=[(b"NAS-01", 0x00, 0x0400), (b"WORKGROUP", 0x00, 0x8400)],
        unit_id="00:00:00:00:00:00",
    )
    monkeypatch.setattr(netbios, "query", lambda interface, targets, *, timeout: [(ADDR4, reply)])
    monkeypatch.setattr(
        neigh,
        "run",
        lambda interface, *, timeout: json.dumps(
            [{"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}]
        ),
    )

    raw = netbios.run(link, [ADDR4], timeout=30.0)
    [observation] = netbios.parse(raw, SEEN)
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.facts == (("hostname", "NAS-01"), ("workgroup", "WORKGROUP"))


def test_run_skips_query_when_budget_exhausted(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    queried: list[bool] = []
    # deadline=5.0; query check at t=1.0 -> remaining with 5s reserve is 0.0.
    ticks = iter([0.0, 1.0, 1.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))

    def fake_query(
        interface: lan.Link, targets: Sequence[ipaddress.IPv4Address], *, timeout: float
    ) -> list[tuple[ipaddress.IPv4Address, bytes]]:
        queried.append(True)
        return []

    monkeypatch.setattr(netbios, "query", fake_query)
    monkeypatch.setattr(neigh, "run", lambda interface, *, timeout: "[]")

    raw = netbios.run(link, [ADDR4], timeout=5.0)
    assert queried == []
    assert json.loads(raw) == {"responses": [], "host": None, "neighbours": []}


def test_parse_host_entry() -> None:
    reply = _build_nbstat_response(
        entries=[(b"THISHOST", 0x00, 0x0400), (b"WORKGROUP", 0x00, 0x8400)],
        unit_id="02:42:c6:33:64:01",
    )
    raw = json.dumps(
        {
            "responses": [],
            "host": {"address": "198.51.100.1", "packet": base64.b64encode(reply).decode("ascii")},
            "neighbours": [],
        }
    )
    assert netbios.parse(raw, SEEN) == []
    [obs] = netbios.parse(raw, SEEN, host_mac="02:00:5e:00:00:01")
    assert obs.mac == "02:00:5e:00:00:01"
    assert obs.address is None
    assert obs.facts == (("hostname", "THISHOST"), ("workgroup", "WORKGROUP"))


def test_query_host_binds_unspecified_and_matches_trn_id(monkeypatch: pytest.MonkeyPatch) -> None:
    host_ip = ipaddress.IPv4Address("198.51.100.1")
    other_ip = ipaddress.IPv4Address("198.51.100.99")
    bound_to: list[tuple[str, int]] = []
    sent: list[tuple[bytes, tuple[str, int]]] = []
    reply_queue: list[tuple[bytes, tuple[str, int]]] = []

    class FakeSocket:
        def __enter__(self) -> FakeSocket:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def bind(self, addr: tuple[str, int]) -> None:
            bound_to.append(addr)

        def settimeout(self, _timeout: float) -> None:
            return None

        def setblocking(self, _flag: bool) -> None:
            return None

        def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
            sent.append((data, addr))
            (trn_id,) = struct.unpack_from("!H", data, 0)
            # Queue a stray sender, a wrong transaction ID, then the matching reply.
            good = _build_nbstat_response(
                entries=[(b"THISHOST", 0x00, 0x0400)],
                trn_id=trn_id,
            )
            wrong_trn = _build_nbstat_response(
                entries=[(b"WRONG", 0x00, 0x0400)],
                trn_id=(trn_id + 1) & 0xFFFF,
            )
            reply_queue.extend(
                [
                    (good, (str(other_ip), netbios.NETBIOS_NS_PORT)),
                    (wrong_trn, (str(host_ip), netbios.NETBIOS_NS_PORT)),
                    (good, (str(host_ip), netbios.NETBIOS_NS_PORT)),
                ]
            )
            return len(data)

        def recvfrom(self, _size: int) -> tuple[bytes, tuple[str, int]]:
            return reply_queue.pop(0)

    class FakeSelector:
        def __init__(self) -> None:
            self._sock: FakeSocket | None = None

        def __enter__(self) -> FakeSelector:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def register(self, fileobj: FakeSocket, _events: int) -> None:
            self._sock = fileobj

        def select(self, timeout: float | None = None) -> list[tuple[object, int]]:
            if not reply_queue or self._sock is None:
                return []
            key = type("Key", (), {"fileobj": self._sock})()
            return [(key, 1)]

    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: FakeSocket())
    monkeypatch.setattr(selectors, "DefaultSelector", FakeSelector)

    packet = netbios.query_host(host_ip, timeout=2.0)
    assert bound_to == [("0.0.0.0", 0)]
    assert len(sent) == 1
    assert sent[0][1] == ("198.51.100.1", netbios.NETBIOS_NS_PORT)
    assert packet is not None
    parsed = netbios.parse_nbstat_response(packet, host_ip)
    assert parsed is not None
    assert netbios.response_facts(parsed) == (("hostname", "THISHOST"),)
