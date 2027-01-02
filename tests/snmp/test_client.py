import dataclasses
import socket
import threading
from typing import override

import pytest

from netrecon.snmp import client, message, usm
from netrecon.snmp.client import Credentials, NoReply, ReportReceived, Session, SnmpError, UdpTransport
from netrecon.snmp.message import Pdu, Value, VarBind
from tests.snmp.agent import AUTH, ENGINE_ID, PRIV, SYS_DESCR, SYS_NAME, USER, VALUES, AgentTransport, FakeAgent

GOOD = Credentials(USER, AUTH, PRIV)


def session(agent: FakeAgent, credentials: Credentials = GOOD, **kwargs: int) -> tuple[Session, AgentTransport]:
    transport = AgentTransport(agent, **kwargs)
    return Session(transport, credentials, timeout=0.5), transport


def test_discover() -> None:
    agent = FakeAgent()
    snmp, transport = session(agent)
    engine = snmp.discover()
    assert (engine.engine_id, engine.boots, engine.time) == (ENGINE_ID, 3, 1000)
    probe = message.decode_message(transport.sent[0])
    assert probe.flags == message.FLAG_REPORTABLE
    assert probe.security.engine_id == b""


def test_get_discovers_then_reads_values() -> None:
    agent = FakeAgent()
    snmp, transport = session(agent)
    missing = (1, 3, 6, 1, 2, 1, 1, 99, 0)
    varbinds = snmp.get([SYS_NAME, SYS_DESCR, missing])
    assert [vb.value for vb in varbinds] == [VALUES[SYS_NAME], VALUES[SYS_DESCR], Value(message.NO_SUCH_OBJECT, None)]
    assert varbinds[2].value.is_exception
    assert len(transport.sent) == 2
    request = message.decode_message(transport.sent[1])
    assert request.flags == message.FLAG_AUTH | message.FLAG_PRIV | message.FLAG_REPORTABLE
    assert request.security.user_name == USER.encode()


@pytest.mark.parametrize(
    ("credentials", "reason"),
    [
        (Credentials("someone", AUTH, PRIV), "doesn't know the user name"),
        (Credentials(USER, "wrong-pass", PRIV), "wrong authentication passphrase"),
    ],
)
def test_rejected_credentials(credentials: Credentials, reason: str) -> None:
    snmp, _ = session(FakeAgent(), credentials)
    with pytest.raises(ReportReceived, match=reason):
        snmp.get([SYS_NAME])


def test_wrong_privacy_passphrase_gets_no_reply() -> None:
    snmp, transport = session(FakeAgent(), Credentials(USER, AUTH, "wrong-pass"))
    with pytest.raises(NoReply):
        snmp.get([SYS_NAME])
    # Discovery, then the request and its retry.
    assert len(transport.sent) == 3


def test_resynchronizes_after_the_agent_reboots() -> None:
    agent = FakeAgent()
    snmp, _ = session(agent)
    snmp.discover()
    agent.boots += 1
    agent.time = 5
    assert snmp.get([SYS_NAME])[0].value == VALUES[SYS_NAME]
    assert snmp.engine is not None
    assert (snmp.engine.boots, snmp.engine.time) == (4, 5)
    assert len(agent.requests) == 2


def test_unauthenticated_time_window_report_is_not_trusted() -> None:
    agent = FakeAgent()
    agent.authenticate_reports = False
    snmp, _ = session(agent)
    snmp.discover()
    agent.boots += 1
    with pytest.raises(ReportReceived, match="time window"):
        snmp.get([SYS_NAME])
    assert len(agent.requests) == 1


def test_retries_after_a_lost_request() -> None:
    snmp, transport = session(FakeAgent(), drop=1)
    snmp.discover()
    assert len(transport.sent) == 2
    assert message.decode_message(transport.sent[0]).msg_id != message.decode_message(transport.sent[1]).msg_id


def test_gives_up_after_retries() -> None:
    snmp, transport = session(FakeAgent(), drop=5)
    with pytest.raises(NoReply):
        snmp.discover()
    assert len(transport.sent) == client.DEFAULT_RETRIES + 1


def test_skips_garbage_and_other_message_ids() -> None:
    agent = FakeAgent()
    snmp, transport = session(agent)
    snmp.discover()
    stale = transport.sent[0]
    transport.extra = [b"\x30\x03junk", agent.handle(stale) or b""]
    assert snmp.get([SYS_NAME])[0].value == VALUES[SYS_NAME]


def test_rejects_a_response_that_fails_authentication() -> None:
    agent = FakeAgent()
    agent.response_keys = dataclasses.replace(agent.keys[USER], auth=bytes(20))
    snmp, _ = session(agent)
    with pytest.raises(SnmpError, match="authentication parameters don't match"):
        snmp.get([SYS_NAME])


def test_rejects_a_response_that_doesnt_decrypt() -> None:
    agent = FakeAgent()
    agent.response_keys = dataclasses.replace(agent.keys[USER], priv=bytes(20))
    snmp, _ = session(agent)
    with pytest.raises(SnmpError, match="malformed reply"):
        snmp.get([SYS_NAME])


@pytest.mark.parametrize(
    ("oid", "reason"),
    [
        ((1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0), "doesn't allow this security level"),
        ((1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0), "couldn't decrypt the request"),
        ((1, 3, 6, 1, 6, 3, 15, 1, 1, 9, 0), "rejected the request (1.3.6.1.6.3.15.1.1.9.0)"),
        ((1, 3, 6, 1, 6, 3, 11, 2, 1, 3, 0), "rejected the request (1.3.6.1.6.3.11.2.1.3.0)"),
        (None, "rejected the request"),
    ],
)
def test_report_reasons(oid: tuple[int, ...] | None, reason: str) -> None:
    assert reason in str(ReportReceived(oid))


def test_gives_up_on_a_stream_of_garbage() -> None:
    ticks = iter(range(100))

    class Garbage:
        sent = 0

        def send(self, _data: bytes) -> None:
            self.sent += 1

        def receive(self, _timeout: float) -> bytes:
            return b"garbage"

        def close(self) -> None:
            pass

    transport = Garbage()
    snmp = Session(transport, GOOD, timeout=3, retries=1, clock=lambda: float(next(ticks)))
    with pytest.raises(NoReply):
        snmp.discover()
    assert transport.sent == 2


def test_rejects_a_response_without_privacy() -> None:
    agent = FakeAgent()
    agent.response_flags = message.FLAG_AUTH
    snmp, _ = session(agent)
    with pytest.raises(SnmpError, match="wasn't authPriv"):
        snmp.get([SYS_NAME])


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (Pdu(message.RESPONSE, 0, 0, 0, ()), "request ID doesn't match"),
        (Pdu(message.GET_REQUEST, 0, 0, 0, ()), "unexpected PDU type 0xa0"),
        (Pdu(message.RESPONSE, -1, 5, 1, ()), "genErr"),
        (Pdu(message.RESPONSE, -1, 42, 1, ()), "error 42"),
        (Pdu(message.RESPONSE, -1, 0, 0, (VarBind(SYS_DESCR, message.NULL),)), "doesn't list the OIDs"),
    ],
)
def test_rejects_bad_responses(response: Pdu, error: str, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = FakeAgent()
    snmp, _ = session(agent)
    original = agent.respond

    def respond(request: message.Message, pdu: Pdu, keys: usm.Keys) -> bytes:
        request_id = pdu.request_id if response.request_id == -1 else response.request_id
        agent.response_pdu = dataclasses.replace(response, request_id=request_id)
        return original(request, pdu, keys)

    monkeypatch.setattr(agent, "respond", respond)
    with pytest.raises(SnmpError, match=error):
        snmp.get([SYS_NAME])


def test_discovery_reply_without_engine_id() -> None:
    agent = FakeAgent()
    agent.engine_id = b""
    snmp, _ = session(agent)
    with pytest.raises(SnmpError, match="no engine ID"):
        snmp.discover()


def test_udp_transport_round_trip() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def echo() -> None:
            data, address = server.recvfrom(1024)
            server.sendto(data[::-1], address)

        thread = threading.Thread(target=echo, daemon=True)
        thread.start()
        with UdpTransport("127.0.0.1", port) as transport:
            transport.send(b"ping")
            assert transport.receive(5) == b"gnip"
            assert transport.receive(0.01) is None
        thread.join(5)


def test_udp_transport_port_unreachable() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
    with UdpTransport("127.0.0.1", port) as transport:
        transport.send(b"ping")
        with pytest.raises(SnmpError, match="nothing is listening"):
            transport.receive(5)


def test_udp_transport_falls_back_to_the_next_address(monkeypatch: pytest.MonkeyPatch) -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unused,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server,
    ):
        unused.bind(("127.0.0.1", 0))
        closed_port = unused.getsockname()[1]
        unused.close()
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        addresses = [
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("127.0.0.1", closed_port)),
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("127.0.0.1", port)),
        ]
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: list(addresses))

        def echo() -> None:
            data, address = server.recvfrom(1024)
            server.sendto(data[::-1], address)

        thread = threading.Thread(target=echo, daemon=True)
        thread.start()
        with UdpTransport("agent.example") as transport:
            transport.send(b"ping")
            assert transport.receive(5) == b"gnip"
        thread.join(5)


def test_udp_transport_without_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: [])
    with pytest.raises(SnmpError, match="has no address"):
        UdpTransport("agent.example")


def test_udp_transport_closes_the_socket_if_connect_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    closed = []

    class Unconnectable(socket.socket):
        @override
        def connect(self, _address: object) -> None:
            raise OSError("no route")

        @override
        def close(self) -> None:
            closed.append(True)
            super().close()

    monkeypatch.setattr(socket, "socket", Unconnectable)
    with pytest.raises(OSError, match="no route"):
        UdpTransport("127.0.0.1")
    assert closed == [True]


def test_udp_transport_unresolvable_host() -> None:
    with pytest.raises(SnmpError, match="can't resolve"):
        UdpTransport("host.invalid")


SYSTEM = (1, 3, 6, 1, 2, 1, 1)


def test_walk_returns_the_subtree_in_order() -> None:
    agent = FakeAgent()
    agent.values[(1, 3, 6, 1, 2, 1, 2, 1, 0)] = Value(0x02, 2)
    snmp, transport = session(agent)
    walked = [vb.oid for vb in snmp.walk(SYSTEM, max_repetitions=2)]
    assert walked == sorted(oid for oid in VALUES if oid[: len(SYSTEM)] == SYSTEM)
    # Discovery, then two full pages and the one that leaves the subtree.
    assert len(transport.sent) == 4


def test_walk_stops_at_the_end_of_the_mib_view() -> None:
    snmp, _ = session(FakeAgent())
    assert len(list(snmp.walk((1, 3)))) == len(VALUES)


def test_walk_rejects_oids_that_go_backwards(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = FakeAgent()
    snmp, _ = session(agent)
    original = agent.answer
    monkeypatch.setattr(agent, "answer", lambda pdu: (*original(pdu), VarBind(SYSTEM, message.NULL)))
    with pytest.raises(SnmpError, match="went backwards at 1.3.6.1.2.1.1"):
        list(snmp.walk((1, 3), max_repetitions=2))


def test_walk_rejects_an_empty_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = FakeAgent()
    monkeypatch.setattr(agent, "answer", lambda _pdu: ())
    snmp, _ = session(agent)
    with pytest.raises(SnmpError, match="GetBulkRequest is empty"):
        list(snmp.walk((1, 3)))
