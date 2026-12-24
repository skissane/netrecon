"""Fakes and local servers shared by the collector's tests."""

import contextlib
import http.server
import ipaddress
import selectors
import socket
import threading
from collections.abc import Callable, Iterator
from typing import Any, ClassVar, override

import paramiko
import pytest


class FakeSocket:
    """A UDP socket that records what's done to it and hands out ``replies``.

    Subclass it in a test and override ``sendto`` or ``recvfrom``. Each subclass
    lists its own instances in ``created``.
    """

    created: ClassVar[list[Any]] = []

    @override
    def __init_subclass__(cls) -> None:
        cls.created = []

    def __init__(self, family: int, _sock_type: int, _proto: int) -> None:
        self.family = family
        self.options: list[tuple[int, int, Any]] = []
        self.bound: Any = None
        self.sent: list[tuple[bytes, Any]] = []
        self.replies: list[tuple[bytes, tuple[str, int]]] = []
        self.closed = False
        self.created.append(self)

    def setsockopt(self, level: int, optname: int, value: Any) -> None:
        self.options.append((level, optname, value))

    def bind(self, address: Any) -> None:
        self.bound = address

    def setblocking(self, _flag: bool) -> None:
        pass

    def settimeout(self, _timeout: float | None) -> None:
        pass

    def sendto(self, data: bytes, address: Any) -> int:
        self.sent.append((data, address))
        return len(data)

    def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[Any, ...]]:
        return self.replies.pop(0)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class FakeSelector:
    """A selector whose sockets are ready while they have ``replies``."""

    def __init__(self) -> None:
        self.registered: list[Any] = []
        self.calls = 0

    def register(self, fileobj: Any, _events: int) -> None:
        self.registered.append(fileobj)

    def ready(self) -> list[Any]:
        return [sock for sock in self.registered if sock.replies]

    def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
        self.calls += 1
        return [(type("Key", (), {"fileobj": sock})(), selectors.EVENT_READ) for sock in self.ready()]

    def __enter__(self) -> FakeSelector:
        return self

    def __exit__(self, *_exc: object) -> None:
        pass


class OnceSelector(FakeSelector):
    """Every socket is ready once."""

    @override
    def ready(self) -> list[Any]:
        return self.registered if self.calls == 1 else []


class AlwaysReady(FakeSelector):
    """Every socket is always ready."""

    @override
    def ready(self) -> list[Any]:
        return self.registered


def use_fake_sockets(
    monkeypatch: pytest.MonkeyPatch, sock: type[FakeSocket], selector: type[FakeSelector] = FakeSelector
) -> None:
    monkeypatch.setattr(socket, "socket", sock)
    monkeypatch.setattr(socket, "if_nametoindex", lambda _name: 7)
    monkeypatch.setattr(selectors, "DefaultSelector", selector)


type Handler = Callable[[socket.socket], None]
type StartServer = Callable[[Handler], ipaddress.IPv4Address]


@contextlib.contextmanager
def tcp_servers(set_port: Callable[[int], None]) -> Iterator[StartServer]:
    """A function that starts a one-connection TCP server on loopback running a
    handler, passes its port to ``set_port``, and returns its address."""
    listeners: list[socket.socket] = []
    threads: list[threading.Thread] = []

    def start(handler: Handler) -> ipaddress.IPv4Address:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.2", 0))
        listener.listen(1)
        listeners.append(listener)
        set_port(listener.getsockname()[1])

        def serve() -> None:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn, contextlib.suppress(OSError):
                handler(conn)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        threads.append(thread)
        return ipaddress.IPv4Address("127.0.0.2")

    yield start
    for listener in listeners:
        listener.close()
    for thread in threads:
        thread.join(5)


@contextlib.contextmanager
def http_server(handler: type[http.server.BaseHTTPRequestHandler]) -> Iterator[str]:
    """Serve ``handler`` on loopback, yielding the server's base URL."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class SshServer[Server: paramiko.ServerInterface]:
    """An SSH server on loopback that takes one connection.

    Subclasses override ``serve``, which runs once the transport has started,
    and set their own attributes before calling ``__init__``."""

    def __init__(self, host_key: paramiko.PKey, server: Server) -> None:
        self.server = server
        self.host_key = host_key
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.transports: list[paramiko.Transport] = []
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self) -> None:
        self.listener.settimeout(10)
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        transport = paramiko.Transport(conn)
        self.transports.append(transport)
        transport.add_server_key(self.host_key)
        try:
            transport.start_server(server=self.server)
        except paramiko.SSHException, EOFError, OSError:
            return
        self.serve(transport)

    def serve(self, transport: paramiko.Transport) -> None:
        raise NotImplementedError

    def close(self) -> None:
        self.listener.close()
        for transport in self.transports:
            transport.close()
        self.thread.join(5)
