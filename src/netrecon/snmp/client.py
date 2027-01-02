"""An SNMPv3 client: engine discovery and authPriv requests over UDP."""

import dataclasses
import secrets
import socket
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Protocol, Self

from netrecon.snmp import ber, message, usm
from netrecon.snmp.ber import Oid
from netrecon.snmp.message import Message, Pdu, ScopedPdu, SecurityParameters, VarBind

DEFAULT_PORT = 161
DEFAULT_TIMEOUT = 2.0
DEFAULT_RETRIES = 1
# How many variables a GetBulkRequest asks for: net-snmp answers 25 in a few kilobytes.
DEFAULT_MAX_REPETITIONS = 25

# usmStats (RFC 3414 5): an agent reports one of these counters when it rejects a request.
USM_STATS = (1, 3, 6, 1, 6, 3, 15, 1, 1)
NOT_IN_TIME_WINDOWS_OID = (*USM_STATS, 2, 0)
REPORT_REASONS = {
    1: "the agent doesn't allow this security level for the user",
    2: "the request was outside the agent's time window",
    3: "the agent doesn't know the user name",
    4: "the agent doesn't know its own engine ID",
    5: "wrong authentication passphrase",
    6: "the agent couldn't decrypt the request: wrong privacy passphrase?",
}


class SnmpError(Exception):
    """The agent didn't answer the request with the values asked for."""


class NoReply(SnmpError):
    """No reply came before the timeout, after every retry."""


class ReportReceived(SnmpError):
    """The agent rejected a request with a report PDU."""

    def __init__(self, oid: Oid | None) -> None:
        self.oid = oid
        reason = None
        if oid is not None and oid[: len(USM_STATS)] == USM_STATS and len(oid) > len(USM_STATS):
            reason = REPORT_REASONS.get(oid[len(USM_STATS)])
        if reason is None:
            reason = "the agent rejected the request" + (f" ({ber.format_oid(oid)})" if oid else "")
        super().__init__(reason)


def _report_oid(pdu: Pdu) -> Oid | None:
    """The counter a report PDU carries, or None if it isn't one."""
    if pdu.tag != message.REPORT or not pdu.varbinds:
        return None
    return pdu.varbinds[0].oid


class Transport(Protocol):
    def send(self, data: bytes) -> None: ...

    def receive(self, timeout: float) -> bytes | None:
        """The next datagram, or None if none comes within ``timeout`` seconds."""
        ...

    def close(self) -> None: ...


class UdpTransport:
    """A UDP socket connected to one agent, so only its datagrams are received.

    If the agent refuses a datagram at one of the host's addresses, the
    transport resends it to the next: localhost resolves to ::1 first, for
    example, while macOS's snmpd listens only on IPv4."""

    # Why the last address tried wouldn't take a connection.
    _error: OSError | None = None

    def __init__(self, host: str, port: int = DEFAULT_PORT) -> None:
        try:
            self._addresses = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        except socket.gaierror as error:
            raise SnmpError(f"can't resolve {host}: {error.strerror}") from None
        # A refusal answers a datagram already sent, so this is always set by then.
        self._sent = b""
        sock = self._connect_next()
        if sock is None:
            raise self._error or SnmpError(f"{host} has no address")
        self.sock = sock

    def _connect_next(self) -> socket.socket | None:
        """A socket connected to the next address that takes a connection, or None if none is left."""
        while self._addresses:
            family, sock_type, proto, _, address = self._addresses.pop(0)
            sock = socket.socket(family, sock_type, proto)
            try:
                sock.connect(address)
            except OSError as error:
                sock.close()
                self._error = error
                continue
            return sock
        return None

    def send(self, data: bytes) -> None:
        self._sent = data
        self.sock.send(data)

    def receive(self, timeout: float) -> bytes | None:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(message.MAX_SIZE)
        except TimeoutError:
            return None
        except ConnectionRefusedError:
            # An ICMP port unreachable for an earlier datagram.
            pass
        sock = self._connect_next()
        if sock is None:
            raise SnmpError("nothing is listening on the agent's port")
        self.sock.close()
        self.sock = sock
        self.sock.send(self._sent)
        return self.receive(timeout)

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@dataclasses.dataclass(frozen=True)
class Credentials:
    user: str
    auth_pass: str
    priv_pass: str


@dataclasses.dataclass(frozen=True)
class Engine:
    """The agent's engine, as discovered at ``seen_at`` on the session's clock."""

    engine_id: bytes
    boots: int
    time: int
    seen_at: float


class Session:
    """Requests to one agent as one user."""

    def __init__(
        self,
        transport: Transport,
        credentials: Credentials,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.transport = transport
        self.credentials = credentials
        self.timeout = timeout
        self.retries = retries
        self.clock = clock
        self.engine: Engine | None = None
        self._keys: tuple[bytes, usm.Keys] | None = None

    def discover(self) -> Engine:
        """Learn the agent's engine ID, boots and time from an unauthenticated request (RFC 3414 4)."""
        probe = ScopedPdu(b"", b"", Pdu(message.GET_REQUEST, message.new_id(), 0, 0, ()))
        empty = SecurityParameters(b"", 0, 0, b"", b"", b"")
        reply = self._exchange(
            lambda msg_id: message.encode_message(
                msg_id, message.FLAG_REPORTABLE, empty, message.encode_scoped_pdu(probe)
            )
        )
        if not reply.security.engine_id:
            raise SnmpError("the agent's reply to discovery has no engine ID")
        self.engine = self._engine_from(reply)
        return self.engine

    def get(self, oids: Sequence[Oid]) -> tuple[VarBind, ...]:
        """The values of ``oids``, with exceptions such as noSuchObject for those the agent doesn't have."""
        pdu = self.request(message.GET_REQUEST, tuple(VarBind(oid, message.NULL) for oid in oids))
        if tuple(vb.oid for vb in pdu.varbinds) != tuple(oids):
            raise SnmpError("the agent's reply doesn't list the OIDs requested")
        return pdu.varbinds

    def walk(self, root: Oid, max_repetitions: int = DEFAULT_MAX_REPETITIONS) -> Iterator[VarBind]:
        """Every variable under ``root``, in order, fetched with GetBulkRequest."""
        current = root
        while True:
            pdu = self.request(message.GET_BULK_REQUEST, (VarBind(current, message.NULL),), 0, max_repetitions)
            if not pdu.varbinds:
                raise SnmpError("the agent's reply to GetBulkRequest is empty")
            for varbind in pdu.varbinds:
                if varbind.value.tag == message.END_OF_MIB_VIEW or varbind.oid[: len(root)] != root:
                    return
                if varbind.oid <= current:
                    raise SnmpError(f"the agent's OIDs went backwards at {ber.format_oid(varbind.oid)}")
                yield varbind
                current = varbind.oid

    def request(self, tag: int, varbinds: tuple[VarBind, ...], error_status: int = 0, error_index: int = 0) -> Pdu:
        """Send an authPriv request and return the agent's response PDU."""
        engine = self.engine or self.discover()
        pdu = Pdu(tag, message.new_id(), error_status, error_index, varbinds)
        reply, scoped = self._authenticated_exchange(engine, pdu)
        # A reboot or clock drift moves the agent's time: an authenticated
        # report carries the new one, so retry once with it (RFC 3414 3.2 7).
        if _report_oid(scoped.pdu) == NOT_IN_TIME_WINDOWS_OID and reply.flags & message.FLAG_AUTH:
            engine = self.engine = self._engine_from(reply)
            reply, scoped = self._authenticated_exchange(engine, pdu)
        if scoped.pdu.tag == message.REPORT:
            raise ReportReceived(_report_oid(scoped.pdu))
        return self._check_response(reply, scoped.pdu, pdu.request_id)

    def _keys_for(self, engine_id: bytes) -> usm.Keys:
        if self._keys is None or self._keys[0] != engine_id:
            keys = usm.Keys.from_passphrases(self.credentials.auth_pass, self.credentials.priv_pass, engine_id)
            self._keys = (engine_id, keys)
        return self._keys[1]

    def _engine_from(self, reply: Message) -> Engine:
        security = reply.security
        return Engine(security.engine_id, security.engine_boots, security.engine_time, self.clock())

    def _authenticated_exchange(self, engine: Engine, pdu: Pdu) -> tuple[Message, ScopedPdu]:
        keys = self._keys_for(engine.engine_id)
        scoped = ScopedPdu(engine.engine_id, b"", pdu)

        def build(msg_id: int) -> bytes:
            security = SecurityParameters(
                engine.engine_id,
                engine.boots,
                engine.time + int(self.clock() - engine.seen_at),
                self.credentials.user.encode(),
                b"",
                secrets.token_bytes(usm.SALT_LEN),
            )
            return message.secure(msg_id, security, keys, scoped)

        reply = self._exchange(build)
        try:
            return reply, message.open_scoped_pdu(reply, keys)
        except message.AuthenticationFailed as error:
            raise SnmpError(str(error)) from None
        except ber.DecodeError as error:
            raise SnmpError(f"malformed reply: {error}") from None

    def _check_response(self, reply: Message, pdu: Pdu, request_id: int) -> Pdu:
        if pdu.tag != message.RESPONSE:
            raise SnmpError(f"unexpected PDU type {pdu.tag:#04x} in reply")
        secure_flags = message.FLAG_AUTH | message.FLAG_PRIV
        if reply.flags & secure_flags != secure_flags:
            raise SnmpError("the reply to an authPriv request wasn't authPriv")
        if pdu.request_id != request_id:
            raise SnmpError("the reply's request ID doesn't match the request's")
        if pdu.error_status:
            status = pdu.error_status
            name = message.ERROR_STATUS[status] if status < len(message.ERROR_STATUS) else f"error {status}"
            raise SnmpError(f"the agent answered {name} (index {pdu.error_index})")
        return pdu

    def _exchange(self, build: Callable[[int], bytes]) -> Message:
        """Send the message ``build`` makes for a new message ID, resending with a new ID
        on timeout, and return the first reply with the ID that decodes."""
        for _ in range(self.retries + 1):
            msg_id = message.new_id()
            self.transport.send(build(msg_id))
            deadline = self.clock() + self.timeout
            while (remaining := deadline - self.clock()) > 0:
                data = self.transport.receive(remaining)
                if data is None:
                    break
                try:
                    reply = message.decode_message(data)
                except ber.DecodeError:
                    continue
                if reply.msg_id == msg_id:
                    return reply
        raise NoReply("no reply from the agent")
