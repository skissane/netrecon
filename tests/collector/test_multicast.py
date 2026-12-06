import errno
import ipaddress
import selectors
import socket
from typing import Any

import pytest

from netrecon.collector import lan, multicast

LINK = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(ipaddress.ip_interface("192.0.2.248/24"), ipaddress.ip_interface("2001:db8:0:1::f8/64")),
)


class FakeSocket:
    """Answers once from the family's documentation address; ``fail`` lists
    the families whose ``sendto`` raises ENETUNREACH."""

    fail: frozenset[int] = frozenset()
    created: list[FakeSocket] = []

    def __init__(self, family: int, _type: int, _proto: int) -> None:
        self.family = family
        self.closed = False
        self.sent: list[tuple[bytes, Any]] = []
        FakeSocket.created.append(self)

    def setsockopt(self, *_args: object) -> None:
        pass

    def bind(self, _address: object) -> None:
        pass

    def setblocking(self, _flag: bool) -> None:
        pass

    def sendto(self, data: bytes, address: Any) -> int:
        if self.family in self.fail:
            raise OSError(errno.ENETUNREACH, "Network is unreachable")
        self.sent.append((data, address))
        return len(data)

    def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[Any, ...]]:
        if self.family == socket.AF_INET:
            return b"v4", ("192.0.2.20", 9)
        return b"v6", ("2001:db8:0:1::20", 9, 0, 0)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class OnceSelector:
    def __init__(self) -> None:
        self.registered: list[Any] = []
        self.calls = 0

    def register(self, fileobj: Any, _events: int) -> None:
        self.registered.append(fileobj)

    def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
        self.calls += 1
        if self.calls == 1:
            return [(type("Key", (), {"fileobj": sock})(), selectors.EVENT_READ) for sock in self.registered]
        return []

    def __enter__(self) -> OnceSelector:
        return self

    def __exit__(self, *_exc: object) -> None:
        pass


@pytest.fixture
def fake_net(monkeypatch: pytest.MonkeyPatch) -> type[FakeSocket]:
    FakeSocket.created = []
    monkeypatch.setattr(socket, "socket", FakeSocket)
    monkeypatch.setattr(socket, "if_nametoindex", lambda _name: 7)
    monkeypatch.setattr(selectors, "DefaultSelector", OnceSelector)
    return FakeSocket


def _query() -> list[tuple[Any, str]]:
    return multicast.query(
        LINK,
        port=9,
        group_v4="239.255.255.250",
        group_v6="ff02::c",
        packets_v4=[b"a", b"b"],
        packets_v6=[b"c"],
        timeout=1.0,
        max_responses=10,
        label="TEST",
    )


def test_query_sends_every_packet_and_collects_replies(fake_net: type[FakeSocket]) -> None:
    assert [text for _ip, text in _query()] == ["v4", "v6"]
    sock4, sock6 = fake_net.created
    assert sock4.sent == [(b"a", ("239.255.255.250", 9)), (b"b", ("239.255.255.250", 9))]
    assert sock6.sent == [(b"c", ("ff02::c", 9, 0, 7))]
    assert all(sock.closed for sock in fake_net.created)


def test_query_skips_a_family_that_fails(
    fake_net: type[FakeSocket], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(fake_net, "fail", frozenset({socket.AF_INET6}))
    assert _query() == [(ipaddress.ip_address("192.0.2.20"), "v4")]
    assert "TEST: IPv6 query failed" in caplog.text
    assert all(sock.closed for sock in fake_net.created)


def test_query_raises_when_every_family_fails(fake_net: type[FakeSocket], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fake_net, "fail", frozenset({socket.AF_INET, socket.AF_INET6}))
    with pytest.raises(OSError, match="unreachable"):
        _query()
    assert all(sock.closed for sock in fake_net.created)
