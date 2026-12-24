import errno
import ipaddress
import socket
from typing import Any, override

import pytest

from netrecon.collector import lan, multicast
from tests.collector.fakes import AlwaysReady, FakeSocket, OnceSelector, use_fake_sockets

LINK = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(ipaddress.ip_interface("192.0.2.248/24"), ipaddress.ip_interface("2001:db8:0:1::f8/64")),
)


class PartialSocket(FakeSocket):
    """Replies on both families, except the families in ``fail``, whose
    ``sendto`` raises ENETUNREACH."""

    fail: frozenset[int] = frozenset()

    @override
    def sendto(self, data: bytes, address: Any) -> int:
        if self.family in self.fail:
            raise OSError(errno.ENETUNREACH, "Network is unreachable")
        return super().sendto(data, address)

    @override
    def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[Any, ...]]:
        if self.family == socket.AF_INET:
            return b"v4", ("192.0.2.20", 9)
        return b"v6", ("2001:db8:0:1::20", 9, 0, 0)


@pytest.fixture
def fake_net(monkeypatch: pytest.MonkeyPatch) -> type[PartialSocket]:
    PartialSocket.created.clear()
    use_fake_sockets(monkeypatch, PartialSocket, OnceSelector)
    return PartialSocket


def _query(*, timeout: float = 1.0) -> list[tuple[Any, str]]:
    return multicast.query(
        LINK,
        port=9,
        group_v4="239.255.255.250",
        group_v6="ff02::c",
        packets_v4=[b"a", b"b"],
        packets_v6=[b"c"],
        timeout=timeout,
        max_responses=10,
        label="TEST",
    )


def test_query_sends_every_packet_and_collects_replies(fake_net: type[PartialSocket]) -> None:
    assert [text for _ip, text in _query()] == ["v4", "v6"]
    sock4, sock6 = fake_net.created
    assert sock4.sent == [(b"a", ("239.255.255.250", 9)), (b"b", ("239.255.255.250", 9))]
    assert sock6.sent == [(b"c", ("ff02::c", 9, 0, 7))]
    assert all(sock.closed for sock in fake_net.created)


def test_query_skips_a_family_that_fails(
    fake_net: type[PartialSocket], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(fake_net, "fail", frozenset({socket.AF_INET6}))
    assert _query() == [(ipaddress.ip_address("192.0.2.20"), "v4")]
    assert "TEST: IPv6 query failed" in caplog.text
    assert all(sock.closed for sock in fake_net.created)


def test_query_raises_when_every_family_fails(fake_net: type[PartialSocket], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fake_net, "fail", frozenset({socket.AF_INET, socket.AF_INET6}))
    with pytest.raises(OSError, match="unreachable"):
        _query()
    assert all(sock.closed for sock in fake_net.created)


def test_query_skips_unreadable_replies_until_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    class BadSocket(FakeSocket):
        @override
        def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[Any, ...]]:
            if self.family == socket.AF_INET:
                raise OSError(errno.ECONNREFUSED, "Connection refused")
            return b"v6", ("not an address", 9, 0, 0)

    use_fake_sockets(monkeypatch, BadSocket, AlwaysReady)
    assert _query(timeout=0.02) == []
