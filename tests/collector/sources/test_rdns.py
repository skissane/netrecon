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
from netrecon.collector.sources import rdns
from netrecon.inventory.addresses import IPAddress
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR4 = ipaddress.IPv4Address("192.0.2.20")
ADDR6 = ipaddress.IPv6Address("2001:db8:0:1::20")
RESOLVER4 = ipaddress.IPv4Address("192.0.2.1")
RESOLVER6 = ipaddress.IPv6Address("2001:db8:0:1::1")


def _build_ptr_response(
    address: IPAddress = ADDR4,
    *,
    query_id: int = 0x1234,
    flags: int = 0x8180,
    qdcount: int = 1,
    qname: str | None = None,
    hostnames: Sequence[str] = (),
    compressed_rr_name: bool = True,
    prefix_non_ptr_rr: bool = False,
) -> bytes:
    """Build a synthetic RFC 1035 DNS PTR response packet."""
    ancount = len(hostnames) + int(prefix_non_ptr_rr)
    header = struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, 0, 0)
    question = b""
    if qdcount:
        q = rdns.encode_dns_name(qname or address.reverse_pointer) + struct.pack(
            "!HH", rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN
        )
        question = q * qdcount

    rr_name = b"\xc0\x0c" if (compressed_rr_name and qdcount) else rdns.encode_dns_name(address.reverse_pointer)
    answers = bytearray()
    if prefix_non_ptr_rr:
        # An A record (type 1) before the PTR record.
        answers.extend(rr_name)
        answers.extend(struct.pack("!HHIH", 1, rdns.DNS_CLASS_IN, 60, 4))
        answers.extend(b"\xc0\x00\x02\x14")

    for hostname in hostnames:
        rdata = rdns.encode_dns_name(hostname)
        answers.extend(rr_name)
        answers.extend(struct.pack("!HHIH", rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN, 300, len(rdata)))
        answers.extend(rdata)

    return header + question + bytes(answers)


def test_encode_dns_name() -> None:
    assert rdns.encode_dns_name("laptop.lan") == b"\x06laptop\x03lan\x00"
    assert rdns.encode_dns_name("laptop.lan.") == b"\x06laptop\x03lan\x00"


@pytest.mark.parametrize(
    ("name", "match"),
    [
        ("", "must not be empty"),
        (".", "must not be empty"),
        ("a..b", "label length"),
        ("a" * 64 + ".lan", "label length"),
        ("café.lan", "must be ASCII"),
        (".".join(["a" * 50] * 6), "exceeds 255"),
    ],
)
def test_encode_dns_name_rejects_invalid(name: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        rdns.encode_dns_name(name)


def test_build_ptr_query_ipv4_and_ipv6() -> None:
    packet4 = rdns.build_ptr_query(ADDR4, 0xABCD)
    assert struct.unpack_from("!HHHHHH", packet4, 0) == (0xABCD, rdns.FLAG_RECURSION_DESIRED, 1, 0, 0, 0)
    decoded4 = rdns.decode_dns_name(packet4, 12)
    assert decoded4 is not None
    qname4, next_offset4 = decoded4
    assert qname4 == "20.2.0.192.in-addr.arpa"
    assert struct.unpack_from("!HH", packet4, next_offset4) == (rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN)

    packet6 = rdns.build_ptr_query(ADDR6, 0x0042)
    assert struct.unpack_from("!HHHHHH", packet6, 0) == (0x0042, rdns.FLAG_RECURSION_DESIRED, 1, 0, 0, 0)
    decoded6 = rdns.decode_dns_name(packet6, 12)
    assert decoded6 is not None
    qname6, next_offset6 = decoded6
    assert qname6 == ADDR6.reverse_pointer
    assert struct.unpack_from("!HH", packet6, next_offset6) == (rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN)


@pytest.mark.parametrize("query_id", [-1, 0x10000])
def test_build_ptr_query_rejects_invalid_id(query_id: int) -> None:
    with pytest.raises(ValueError, match="Query ID"):
        rdns.build_ptr_query(ADDR4, query_id)


def test_decode_dns_name_with_compression_pointers() -> None:
    # Header (12 bytes) + "example.lan" at offset 12 + "host" + pointer to offset 12.
    prefix = b"\x00" * 12
    base_name = rdns.encode_dns_name("example.lan")
    compressed_offset = len(prefix) + len(base_name)
    packet = prefix + base_name + b"\x04host\xc0\x0c"
    assert rdns.decode_dns_name(packet, compressed_offset) == ("host.example.lan", len(packet))


def test_decode_dns_name_rejects_loops_and_bounds() -> None:
    # Self-referencing compression pointer at offset 0.
    assert rdns.decode_dns_name(b"\xc0\x00", 0) is None
    # Two-step pointer cycle: offset 0 -> 2 -> 0.
    assert rdns.decode_dns_name(b"\xc0\x02\xc0\x00", 0) is None
    # Pointer past end of packet.
    assert rdns.decode_dns_name(b"\xc0\xff", 0) is None
    # Truncated compression pointer.
    assert rdns.decode_dns_name(b"\xc0", 0) is None
    # Reserved label type (0x40).
    assert rdns.decode_dns_name(b"\x40\x00", 0) is None
    # Truncated label.
    assert rdns.decode_dns_name(b"\x05abc", 0) is None
    # Out-of-range offset.
    assert rdns.decode_dns_name(b"\x00", -1) is None
    assert rdns.decode_dns_name(b"\x00", 1) is None


def test_parse_ptr_response_ipv4_ipv6_and_multiple_answers() -> None:
    packet = _build_ptr_response(
        ADDR4,
        query_id=0x2233,
        hostnames=["laptop.lan", "laptop-alt.lan"],
        prefix_non_ptr_rr=True,
    )
    assert rdns.parse_ptr_response(packet, ADDR4) == rdns.RdnsResponse(
        address=ADDR4,
        query_id=0x2233,
        hostnames=("laptop.lan", "laptop-alt.lan"),
    )

    packet6 = _build_ptr_response(ADDR6, query_id=0x3344, hostnames=["server.lan"], compressed_rr_name=False)
    assert rdns.parse_ptr_response(packet6, ADDR6) == rdns.RdnsResponse(
        address=ADDR6,
        query_id=0x3344,
        hostnames=("server.lan",),
    )


def test_parse_ptr_response_with_compressed_rdata_and_control_chars() -> None:
    # Build a packet with two PTR answers where the second RDATA uses a pointer into the first RDATA,
    # and a third PTR answer contains a control character (filtered out).
    qname = rdns.encode_dns_name(ADDR4.reverse_pointer)
    header = struct.pack("!HHHHHH", 0x5566, 0x8180, 1, 3, 0, 0)
    question = qname + struct.pack("!HH", rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN)
    first_rdata = rdns.encode_dns_name("alpha.home.lan")
    first_rr_offset = len(header) + len(question)
    # Pointer to "home.lan" inside first_rdata: rr_name (2) + rr_head (10) + "\x05alpha" (6).
    home_lan_offset = first_rr_offset + 2 + 10 + 6
    second_rdata = b"\x04beta" + struct.pack("!H", 0xC000 | home_lan_offset)
    third_rdata = b"\x05bad\x01x\x03lan\x00"

    answers = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN, 300, len(first_rdata))
        + first_rdata
        + b"\xc0\x0c"
        + struct.pack("!HHIH", rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN, 300, len(second_rdata))
        + second_rdata
        + b"\xc0\x0c"
        + struct.pack("!HHIH", rdns.DNS_TYPE_PTR, rdns.DNS_CLASS_IN, 300, len(third_rdata))
        + third_rdata
    )
    parsed = rdns.parse_ptr_response(header + question + answers, ADDR4)
    assert parsed == rdns.RdnsResponse(
        address=ADDR4,
        query_id=0x5566,
        hostnames=("alpha.home.lan", "beta.home.lan"),
    )


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"\x00" * 11,
        # Query bit (QR=0).
        _build_ptr_response(ADDR4, flags=0x0100, hostnames=["laptop.lan"]),
        # NXDOMAIN (RCODE=3).
        _build_ptr_response(ADDR4, flags=0x8183, hostnames=[]),
        # SERVFAIL (RCODE=2) and REFUSED (RCODE=5).
        _build_ptr_response(ADDR4, flags=0x8182, hostnames=["laptop.lan"]),
        _build_ptr_response(ADDR4, flags=0x8185, hostnames=["laptop.lan"]),
        # Zero answers.
        _build_ptr_response(ADDR4, hostnames=[]),
        # QNAME mismatch.
        _build_ptr_response(ADDR4, qname="99.2.0.192.in-addr.arpa", hostnames=["wrong.lan"]),
        # Only non-PTR RR present.
        _build_ptr_response(ADDR4, hostnames=[], prefix_non_ptr_rr=True),
        # Truncated question.
        struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + b"\x05abc",
        # Truncated RR header.
        struct.pack("!HHHHHH", 0x1234, 0x8180, 0, 1, 0, 0) + b"\x00" + b"\x00" * 5,
        # RDATA extends past packet.
        struct.pack("!HHHHHH", 0x1234, 0x8180, 0, 1, 0, 0) + b"\x00" + struct.pack("!HHIH", 12, 1, 60, 50),
        # PTR RDATA points to compression loop.
        struct.pack("!HHHHHH", 0x1234, 0x8180, 0, 1, 0, 0) + b"\x00" + struct.pack("!HHIH", 12, 1, 60, 2) + b"\xc0\x00",
        # PTR RDATA extends past rdlength.
        struct.pack("!HHHHHH", 0x1234, 0x8180, 0, 1, 0, 0)
        + b"\x00"
        + struct.pack("!HHIH", 12, 1, 60, 2)
        + b"\x04host\x00",
    ],
)
def test_parse_ptr_response_rejects_malformed(packet: bytes) -> None:
    assert rdns.parse_ptr_response(packet, ADDR4) is None


def test_response_facts_deduplicates_and_sorts() -> None:
    response = rdns.RdnsResponse(
        address=ADDR4,
        query_id=1,
        hostnames=("zeta.lan", "Alpha.lan", "ALPHA.LAN", "beta.lan"),
    )
    assert rdns.response_facts(response) == (
        ("hostname", "Alpha.lan"),
        ("hostname", "beta.lan"),
        ("hostname", "zeta.lan"),
    )


def test_parse_fixture(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    known: dict[IPAddress, str] = {
        ADDR4: "02:00:5e:00:00:14",
        ADDR6: "02:00:5e:00:00:14",
        ipaddress.IPv4Address("192.0.2.25"): "02:00:5e:00:00:19",
    }
    observations = rdns.parse(read_fixture("rdns.json"), SEEN, known)
    assert [(o.mac, o.address, o.facts) for o in observations] == [
        ("02:00:5e:00:00:14", None, (("hostname", "laptop.lan"),)),
        ("02:00:5e:00:00:19", None, (("hostname", "printer.lan"),)),
    ]
    assert all(o.source == "rdns" and o.seen == SEEN for o in observations)
    assert "1 of 4 rDNS responses have no known MAC" in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \n",
        "not json",
        "[]",
        '{"responses": {}}',
    ],
)
def test_parse_empty_or_malformed_top_level(text: str) -> None:
    assert rdns.parse(text, SEEN, {ADDR4: "02:00:5e:00:00:14"}) == []


def test_parse_skips_malformed_entries(caplog: pytest.LogCaptureFixture) -> None:
    good_packet = base64.b64encode(_build_ptr_response(ADDR4, hostnames=["good.lan"])).decode("ascii")
    payload = {
        "resolver": "192.0.2.1",
        "responses": [
            "not-a-dict",
            {"address": 123, "packet": good_packet},
            {"address": "not-an-ip", "packet": good_packet},
            {"address": "192.0.2.21", "packet": "!!!not-base64!!!"},
            {"address": "192.0.2.22", "packet": base64.b64encode(b"short").decode("ascii")},
            {"address": "192.0.2.20", "packet": good_packet},
        ],
    }
    [observation] = rdns.parse(json.dumps(payload), SEEN, {ADDR4: "02:00:5e:00:00:14"})
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.address is None
    assert observation.facts == (("hostname", "good.lan"),)
    assert "Skipping malformed rDNS response" in caplog.text
    assert "Skipping unparseable rDNS target address" in caplog.text
    assert "invalid base64 packet" in caplog.text


def test_filter_targets_excludes_non_dns_scopes_and_caps(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(rdns, "MAX_TARGETS", 3)
    targets: list[IPAddress] = [
        ipaddress.IPv6Address("fe80::1"),  # link-local
        ipaddress.IPv4Address("169.254.1.1"),  # link-local
        ipaddress.IPv4Address("224.0.0.251"),  # multicast
        ipaddress.IPv6Address("ff02::1"),  # multicast
        ipaddress.IPv4Address("127.0.0.1"),  # loopback
        ipaddress.IPv6Address("::1"),  # loopback
        ipaddress.IPv4Address("0.0.0.0"),  # unspecified
        ipaddress.IPv6Address("::"),  # unspecified
        ipaddress.IPv4Address("192.0.2.10"),
        ipaddress.IPv4Address("192.0.2.10"),  # duplicate
        ipaddress.IPv6Address("2001:db8:0:1::10"),
        ipaddress.IPv4Address("192.0.2.11"),
        ipaddress.IPv4Address("192.0.2.12"),  # capped
    ]
    assert rdns._filter_targets(targets) == [
        ipaddress.IPv4Address("192.0.2.10"),
        ipaddress.IPv6Address("2001:db8:0:1::10"),
        ipaddress.IPv4Address("192.0.2.11"),
    ]
    assert "more than 3 targets" in caplog.text


def test_query_empty_targets() -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    assert rdns.query(link, RESOLVER4, []) == []
    assert rdns.query(link, RESOLVER4, [ipaddress.IPv6Address("fe80::1")]) == []


def test_query_sliding_window_validates_sender_and_handles_nxdomain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rdns, "MAX_IN_FLIGHT", 2)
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

        def sendto(self, data: bytes, address: tuple[str, int]) -> int:
            self.sent.append((data, address))
            (query_id,) = struct.unpack_from("!H", data, 0)
            decoded = rdns.decode_dns_name(data, 12)
            assert decoded is not None
            qname, _ = decoded
            if qname == ADDR4.reverse_pointer:
                # Deliver wrong IP, wrong port, wrong query_id, short packet, then real reply.
                self.replies.append((_build_ptr_response(ADDR4, query_id=query_id), ("192.0.2.99", 53)))
                self.replies.append((_build_ptr_response(ADDR4, query_id=query_id), ("192.0.2.1", 5353)))
                self.replies.append((_build_ptr_response(ADDR4, query_id=query_id ^ 0x1000), ("192.0.2.1", 53)))
                self.replies.append((b"\x00", ("192.0.2.1", 53)))
                self.replies.append(
                    (_build_ptr_response(ADDR4, query_id=query_id, hostnames=["laptop.lan"]), ("192.0.2.1", 53))
                )
            elif qname == ipaddress.IPv4Address("192.0.2.21").reverse_pointer:
                # NXDOMAIN still pops from pending immediately.
                self.replies.append(
                    (
                        _build_ptr_response(
                            ipaddress.IPv4Address("192.0.2.21"), query_id=query_id, flags=0x8183, hostnames=[]
                        ),
                        ("192.0.2.1", 53),
                    )
                )
            elif qname == ADDR6.reverse_pointer:
                self.replies.append(
                    (_build_ptr_response(ADDR6, query_id=query_id, hostnames=["ipv6host.lan"]), ("192.0.2.1", 53))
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

    targets: list[IPAddress] = [ADDR4, ipaddress.IPv4Address("192.0.2.21"), ADDR6]
    responses = rdns.query(link, RESOLVER4, targets, timeout=5.0)
    assert len(responses) == 3
    assert [addr for addr, _pkt in responses] == [ADDR4, ipaddress.IPv4Address("192.0.2.21"), ADDR6]
    assert created[0].family == socket.AF_INET
    assert created[0].bound == ("192.0.2.248", 0)
    assert len(created[0].sent) == 3
    assert created[0].closed
    # 4 invalid packets + 3 valid replies = 7 select calls, exited immediately without idle timeout.
    assert selector_calls == 7


def test_query_ipv6_and_off_lan_resolver_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(
            ipaddress.ip_interface("192.0.2.248/24"),
            ipaddress.ip_interface("2001:db8:0:1::f8/64"),
        ),
    )
    created: list[Any] = []

    class FakeSocket:
        def __init__(self, family: int, sock_type: int, proto: int) -> None:
            self.family = family
            self.bound: Any = None
            created.append(self)

        def bind(self, address: Any) -> None:
            self.bound = address

        def setblocking(self, _flag: bool) -> None:
            pass

        def sendto(self, data: bytes, _address: tuple[str, int]) -> int:
            return len(data)

        def __enter__(self) -> FakeSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    class EmptySelector:
        def register(self, _fileobj: object, _events: int) -> None:
            pass

        def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
            return []

        def __enter__(self) -> EmptySelector:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    monkeypatch.setattr(socket, "socket", FakeSocket)
    monkeypatch.setattr(selectors, "DefaultSelector", EmptySelector)

    # On-LAN IPv6 resolver binds to the LAN's IPv6 address.
    assert rdns.query(link, RESOLVER6, [ADDR4], timeout=1.0) == []
    assert created[0].family == socket.AF_INET6
    assert created[0].bound == ("2001:db8:0:1::f8", 0)

    # Off-LAN IPv4 resolver leaves the socket unbound so the kernel routes it.
    off_lan = ipaddress.IPv4Address("198.51.100.53")
    assert rdns.query(link, off_lan, [ADDR4], timeout=1.0) == []
    assert created[1].family == socket.AF_INET
    assert created[1].bound is None


def test_query_handles_send_errors_and_deadline(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )

    class FailingSocket:
        def __init__(self, *_args: object) -> None:
            pass

        def bind(self, _address: object) -> None:
            pass

        def setblocking(self, _flag: bool) -> None:
            pass

        def sendto(self, _data: bytes, _address: tuple[str, int]) -> int:
            raise OSError("network unreachable")

        def __enter__(self) -> FailingSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    class EmptySelector:
        def register(self, _fileobj: object, _events: int) -> None:
            pass

        def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
            return []

        def __enter__(self) -> EmptySelector:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    monkeypatch.setattr(socket, "socket", FailingSocket)
    monkeypatch.setattr(selectors, "DefaultSelector", EmptySelector)
    ticks = iter([0.0, 0.5, 5.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))

    assert rdns.query(link, RESOLVER4, [ADDR4, ipaddress.IPv4Address("192.0.2.21")], timeout=2.0) == []
    assert "2 of 2 queries not sent" in caplog.text


def test_query_frees_slots_of_unanswered_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rdns, "MAX_IN_FLIGHT", 1)
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    lost = ipaddress.IPv4Address("192.0.2.21")
    clock = 0.0
    waits: list[float] = []

    class FakeSocket:
        def __init__(self, *_args: object) -> None:
            self.replies: list[tuple[bytes, tuple[str, int]]] = []

        def bind(self, _address: object) -> None:
            pass

        def setblocking(self, _flag: bool) -> None:
            pass

        def sendto(self, data: bytes, _address: tuple[str, int]) -> int:
            (query_id,) = struct.unpack_from("!H", data, 0)
            decoded = rdns.decode_dns_name(data, 12)
            assert decoded is not None
            if decoded[0] == ADDR4.reverse_pointer:
                self.replies.append((_build_ptr_response(ADDR4, query_id=query_id), ("192.0.2.1", 53)))
            return len(data)

        def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
            return self.replies.pop(0)

        def __enter__(self) -> FakeSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    class FakeSelector:
        def __init__(self) -> None:
            self.sock: FakeSocket | None = None

        def register(self, fileobj: FakeSocket, _events: int) -> None:
            self.sock = fileobj

        def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
            nonlocal clock
            assert self.sock is not None and timeout is not None
            if self.sock.replies:
                return [(type("Key", (), {"fileobj": self.sock})(), selectors.EVENT_READ)]
            waits.append(timeout)
            clock += timeout
            return []

        def __enter__(self) -> FakeSelector:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    monkeypatch.setattr(socket, "socket", FakeSocket)
    monkeypatch.setattr(selectors, "DefaultSelector", FakeSelector)
    monkeypatch.setattr(time, "monotonic", lambda: clock)

    responses = rdns.query(link, RESOLVER4, [lost, ADDR4], timeout=10.0)
    assert [address for address, _packet in responses] == [ADDR4]
    assert waits == [rdns._PER_QUERY_TIMEOUT]


def test_run_without_resolver(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    raw = rdns.run(link, None, [ADDR4])
    assert json.loads(raw) == {"resolver": None, "responses": []}
    assert "no resolver configured" in caplog.text


def test_run_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    reply = _build_ptr_response(ADDR4, hostnames=["router-known.lan"])
    monkeypatch.setattr(rdns, "query", lambda interface, resolver, targets, *, timeout: [(ADDR4, reply)])

    raw = rdns.run(link, RESOLVER4, [ADDR4], timeout=30.0)
    assert json.loads(raw)["resolver"] == "192.0.2.1"
    [observation] = rdns.parse(raw, SEEN, {ADDR4: "02:00:5e:00:00:14"})
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.address is None
    assert observation.facts == (("hostname", "router-known.lan"),)
