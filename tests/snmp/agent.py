"""A fake SNMPv3 agent for the client's tests, with an in-memory transport to it."""

import dataclasses
import secrets

from netrecon.snmp import ber, message, usm
from netrecon.snmp.ber import Oid
from netrecon.snmp.message import Message, Pdu, ScopedPdu, SecurityParameters, Value, VarBind

ENGINE_ID = bytes.fromhex("80001f888002005e00000100000000")
USER = "netrecon"
AUTH = "auth-pass-1"
PRIV = "priv-pass-2"
SYS_NAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)
SYS_OBJECT_ID = (1, 3, 6, 1, 2, 1, 1, 2, 0)
SYS_UPTIME = (1, 3, 6, 1, 2, 1, 1, 3, 0)
VALUES: dict[Oid, Value] = {
    SYS_NAME: Value(ber.OCTET_STRING, b"lab-nas"),
    SYS_DESCR: Value(ber.OCTET_STRING, b"Linux lab-nas 6.8.0 x86_64"),
    SYS_OBJECT_ID: Value(ber.OBJECT_IDENTIFIER, (1, 3, 6, 1, 4, 1, 8072, 3, 2, 10)),
    SYS_UPTIME: Value(message.TIMETICKS, 9_006_042),
}
TIME_WINDOW = 150


def usm_stat(counter: int) -> Oid:
    return (1, 3, 6, 1, 6, 3, 15, 1, 1, counter, 0)


class FakeAgent:
    """Answers requests as net-snmp does, including dropping one it can't decrypt."""

    def __init__(self, users: dict[str, tuple[str, str]] | None = None) -> None:
        self.keys = {
            name: usm.Keys.from_passphrases(auth, priv, ENGINE_ID)
            for name, (auth, priv) in (users or {USER: (AUTH, PRIV)}).items()
        }
        self.values = dict(VALUES)
        self.boots = 3
        self.time = 1000
        self.requests: list[Pdu] = []
        # Set to tamper with a response before it's sent.
        self.response_pdu: Pdu | None = None
        self.response_flags = message.FLAG_AUTH | message.FLAG_PRIV
        # Set to secure responses with the wrong keys.
        self.response_keys: usm.Keys | None = None
        self.authenticate_reports = True
        self.engine_id = ENGINE_ID

    def security(self, user: bytes = b"", salt: bytes = b"") -> SecurityParameters:
        return SecurityParameters(self.engine_id, self.boots, self.time, user, b"", salt)

    def handle(self, data: bytes) -> bytes | None:
        request = message.decode_message(data)
        if not request.security.engine_id:
            return self.report(request, usm_stat(4))
        keys = self.keys.get(request.security.user_name.decode())
        if keys is None:
            return self.report(request, usm_stat(3))
        try:
            scoped = message.open_scoped_pdu(request, keys)
        except message.AuthenticationFailed:
            return self.report(request, usm_stat(5))
        except ber.DecodeError:
            return None
        self.requests.append(scoped.pdu)
        if request.security.engine_boots != self.boots or abs(request.security.engine_time - self.time) > TIME_WINDOW:
            return self.report(request, usm_stat(2), keys)
        return self.respond(request, scoped.pdu, keys)

    def report(self, request: Message, oid: Oid, keys: usm.Keys | None = None) -> bytes:
        """A report, unauthenticated unless ``keys`` are given."""
        scoped = ScopedPdu(ENGINE_ID, b"", Pdu(message.REPORT, 0, 0, 0, (VarBind(oid, Value(message.COUNTER32, 1)),)))
        encoded = message.encode_scoped_pdu(scoped)
        if keys is None or not self.authenticate_reports:
            return message.encode_message(request.msg_id, 0, self.security(request.security.user_name), encoded)
        security = dataclasses.replace(
            self.security(request.security.user_name), auth_params=bytes(usm.AUTH_PARAMS_LEN)
        )
        raw = message.encode_message(request.msg_id, message.FLAG_AUTH, security, encoded)
        return usm.sign(keys.auth, raw, message.decode_message(raw).auth_offset)

    def answer(self, pdu: Pdu) -> tuple[VarBind, ...]:
        if pdu.tag != message.GET_BULK_REQUEST:
            return tuple(
                VarBind(vb.oid, self.values.get(vb.oid, Value(message.NO_SUCH_OBJECT, None))) for vb in pdu.varbinds
            )
        # One repeater, with max-repetitions in the error-index field.
        after = [oid for oid in sorted(self.values) if oid > pdu.varbinds[0].oid][: pdu.error_index]
        varbinds = tuple(VarBind(oid, self.values[oid]) for oid in after)
        if len(after) < pdu.error_index:
            last = after[-1] if after else pdu.varbinds[0].oid
            varbinds += (VarBind(last, Value(message.END_OF_MIB_VIEW, None)),)
        return varbinds

    def respond(self, request: Message, pdu: Pdu, keys: usm.Keys) -> bytes:
        varbinds = self.answer(pdu)
        keys = self.response_keys or keys
        response = self.response_pdu or Pdu(message.RESPONSE, pdu.request_id, 0, 0, varbinds)
        scoped = ScopedPdu(ENGINE_ID, b"", response)
        security = self.security(request.security.user_name, secrets.token_bytes(usm.SALT_LEN))
        if self.response_flags & message.FLAG_PRIV:
            return message.secure(request.msg_id, security, keys, scoped, reportable=False)
        raw = message.encode_message(
            request.msg_id,
            self.response_flags,
            dataclasses.replace(security, auth_params=bytes(usm.AUTH_PARAMS_LEN), priv_params=b""),
            message.encode_scoped_pdu(scoped),
        )
        if not self.response_flags & message.FLAG_AUTH:
            return raw
        return usm.sign(keys.auth, raw, message.decode_message(raw).auth_offset)


class AgentTransport:
    """Hands each datagram to a fake agent, queueing its replies after ``extra`` ones."""

    def __init__(self, agent: FakeAgent, *, drop: int = 0) -> None:
        self.agent = agent
        self.drop = drop
        self.sent: list[bytes] = []
        self.pending: list[bytes] = []
        self.extra: list[bytes] = []
        self.closed = False

    def send(self, data: bytes) -> None:
        self.sent.append(data)
        if self.drop:
            self.drop -= 1
            return
        self.pending.extend(self.extra)
        self.extra = []
        reply = self.agent.handle(data)
        if reply is not None:
            self.pending.append(reply)

    def receive(self, timeout: float) -> bytes | None:
        return self.pending.pop(0) if self.pending else None

    def close(self) -> None:
        self.closed = True
