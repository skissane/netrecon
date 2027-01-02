"""SNMPv3 messages (RFC 3412) with USM security parameters (RFC 3414) and their PDUs (RFC 3416).

Pure functions from values to bytes and back, with no sockets.
``secure`` and ``open_scoped_pdu`` apply the keys they're given.
"""

import dataclasses
import secrets

from netrecon.snmp import ber, usm
from netrecon.snmp.ber import Oid

VERSION_3 = 3
SECURITY_MODEL_USM = 3
# The largest UDP payload over IPv4, which a reply may use.
MAX_SIZE = 65507

FLAG_AUTH = 0x01
FLAG_PRIV = 0x02
FLAG_REPORTABLE = 0x04

GET_REQUEST = 0xA0
GET_NEXT_REQUEST = 0xA1
RESPONSE = 0xA2
GET_BULK_REQUEST = 0xA5
REPORT = 0xA8

# SNMPv2-SMI's application types.
IP_ADDRESS = 0x40
COUNTER32 = 0x41
GAUGE32 = 0x42
TIMETICKS = 0x43
OPAQUE = 0x44
COUNTER64 = 0x46
_UNSIGNED = frozenset({COUNTER32, GAUGE32, TIMETICKS, COUNTER64})

# Placeholders for a variable binding with no value (RFC 3416 3).
NO_SUCH_OBJECT = 0x80
NO_SUCH_INSTANCE = 0x81
END_OF_MIB_VIEW = 0x82
_EXCEPTIONS = frozenset({NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW})

# RFC 3416 3's error-status values.
ERROR_STATUS = (
    "noError",
    "tooBig",
    "noSuchName",
    "badValue",
    "readOnly",
    "genErr",
    "noAccess",
    "wrongType",
    "wrongLength",
    "wrongEncoding",
    "wrongValue",
    "noCreation",
    "inconsistentValue",
    "resourceUnavailable",
    "commitFailed",
    "undoFailed",
    "authorizationError",
    "notWritable",
    "inconsistentName",
)

_MAX_ID = 2**31 - 1


def new_id() -> int:
    return secrets.randbelow(_MAX_ID) + 1


@dataclasses.dataclass(frozen=True)
class Value:
    """A variable binding's value.

    ``data`` is an int for INTEGER and the unsigned types, an OID for OBJECT
    IDENTIFIER, None for NULL and the exceptions, and bytes for anything else."""

    tag: int
    data: int | bytes | Oid | None

    @property
    def is_exception(self) -> bool:
        return self.tag in _EXCEPTIONS


NULL = Value(ber.NULL, None)


@dataclasses.dataclass(frozen=True)
class VarBind:
    oid: Oid
    value: Value


@dataclasses.dataclass(frozen=True)
class Pdu:
    tag: int
    request_id: int
    # A GetBulkRequest puts non-repeaters and max-repetitions in these fields.
    error_status: int
    error_index: int
    varbinds: tuple[VarBind, ...]


@dataclasses.dataclass(frozen=True)
class SecurityParameters:
    engine_id: bytes
    engine_boots: int
    engine_time: int
    user_name: bytes
    auth_params: bytes
    priv_params: bytes


@dataclasses.dataclass(frozen=True)
class ScopedPdu:
    context_engine_id: bytes
    context_name: bytes
    pdu: Pdu


@dataclasses.dataclass(frozen=True)
class Message:
    """A decoded message, with its scoped PDU still encrypted if it has privacy.

    ``auth_offset`` is where the authentication parameters start in ``raw``."""

    msg_id: int
    max_size: int
    flags: int
    security: SecurityParameters
    scoped_data: ber.Element
    auth_offset: int
    raw: bytes


def encode_value(value: Value) -> bytes:
    data = value.data
    if data is None:
        return ber.tlv(value.tag, b"")
    if isinstance(data, int):
        return ber.encode_integer(data, value.tag)
    if isinstance(data, bytes):
        return ber.encode_octets(data, value.tag)
    return ber.encode_oid(data)


def decode_value(element: ber.Element) -> Value:
    tag = element.tag
    if tag == ber.INTEGER:
        return Value(tag, ber.decode_integer(element))
    if tag in _UNSIGNED:
        return Value(tag, ber.decode_unsigned(element, tag))
    if tag == ber.OBJECT_IDENTIFIER:
        return Value(tag, ber.decode_oid(element))
    if tag == ber.NULL or tag in _EXCEPTIONS:
        return Value(tag, None)
    return Value(tag, element.value)


def encode_pdu(pdu: Pdu) -> bytes:
    varbinds = ber.sequence(*(ber.sequence(ber.encode_oid(vb.oid), encode_value(vb.value)) for vb in pdu.varbinds))
    return ber.sequence(
        ber.encode_integer(pdu.request_id),
        ber.encode_integer(pdu.error_status),
        ber.encode_integer(pdu.error_index),
        varbinds,
        tag=pdu.tag,
    )


def decode_pdu(element: ber.Element) -> Pdu:
    try:
        request_id, error_status, error_index, varbinds = ber.children(element, element.tag)
    except ValueError:
        raise ber.DecodeError("a PDU has four fields") from None
    bindings = []
    for varbind in ber.children(varbinds):
        try:
            name, value = ber.children(varbind)
        except ValueError:
            raise ber.DecodeError("a variable binding has two fields") from None
        bindings.append(VarBind(ber.decode_oid(name), decode_value(value)))
    return Pdu(
        element.tag,
        ber.decode_integer(request_id),
        ber.decode_integer(error_status),
        ber.decode_integer(error_index),
        tuple(bindings),
    )


def encode_scoped_pdu(scoped: ScopedPdu) -> bytes:
    return ber.sequence(
        ber.encode_octets(scoped.context_engine_id), ber.encode_octets(scoped.context_name), encode_pdu(scoped.pdu)
    )


def decode_scoped_pdu(element: ber.Element) -> ScopedPdu:
    try:
        engine_id, name, pdu = ber.children(element)
    except ValueError:
        raise ber.DecodeError("a scoped PDU has three fields") from None
    return ScopedPdu(ber.expect(engine_id, ber.OCTET_STRING), ber.expect(name, ber.OCTET_STRING), decode_pdu(pdu))


def encode_message(msg_id: int, flags: int, security: SecurityParameters, scoped_data: bytes) -> bytes:
    """A message around an encoded scoped PDU, or the OCTET STRING of an encrypted one."""
    usm_params = ber.sequence(
        ber.encode_octets(security.engine_id),
        ber.encode_integer(security.engine_boots),
        ber.encode_integer(security.engine_time),
        ber.encode_octets(security.user_name),
        ber.encode_octets(security.auth_params),
        ber.encode_octets(security.priv_params),
    )
    header = ber.sequence(
        ber.encode_integer(msg_id),
        ber.encode_integer(MAX_SIZE),
        ber.encode_octets(bytes([flags])),
        ber.encode_integer(SECURITY_MODEL_USM),
    )
    return ber.sequence(ber.encode_integer(VERSION_3), header, ber.encode_octets(usm_params), scoped_data)


def decode_message(raw: bytes) -> Message:
    try:
        version, header, security, scoped_data = ber.children(ber.parse(raw))
        msg_id, max_size, flags, model = ber.children(header)
    except ValueError:
        raise ber.DecodeError("not an SNMPv3 message") from None
    if ber.decode_integer(version) != VERSION_3:
        raise ber.DecodeError("not an SNMPv3 message")
    if ber.decode_integer(model) != SECURITY_MODEL_USM:
        raise ber.DecodeError("not a USM message")
    flag_bytes = ber.expect(flags, ber.OCTET_STRING)
    if len(flag_bytes) != 1:
        raise ber.DecodeError("msgFlags is one byte")
    usm_fields = ber.children(ber.parse(ber.expect(security, ber.OCTET_STRING), security.offset))
    if len(usm_fields) != 6:
        raise ber.DecodeError("USM security parameters have six fields")
    engine_id, boots, time, user, auth, priv = usm_fields
    return Message(
        ber.decode_integer(msg_id),
        ber.decode_integer(max_size),
        flag_bytes[0],
        SecurityParameters(
            ber.expect(engine_id, ber.OCTET_STRING),
            ber.decode_integer(boots),
            ber.decode_integer(time),
            ber.expect(user, ber.OCTET_STRING),
            ber.expect(auth, ber.OCTET_STRING),
            ber.expect(priv, ber.OCTET_STRING),
        ),
        scoped_data,
        auth.offset,
        raw,
    )


class AuthenticationFailed(Exception):
    """A message's authentication parameters don't match it, or it needs keys that weren't given."""


def secure(
    msg_id: int, security: SecurityParameters, keys: usm.Keys, scoped: ScopedPdu, *, reportable: bool = True
) -> bytes:
    """An authPriv message: the scoped PDU encrypted with the salt in ``security.priv_params``, then signed."""
    encrypted = usm.encrypt(
        keys.priv, security.engine_boots, security.engine_time, security.priv_params, encode_scoped_pdu(scoped)
    )
    unsigned = dataclasses.replace(security, auth_params=bytes(usm.AUTH_PARAMS_LEN))
    flags = FLAG_AUTH | FLAG_PRIV | (FLAG_REPORTABLE if reportable else 0)
    raw = encode_message(msg_id, flags, unsigned, ber.encode_octets(encrypted))
    return usm.sign(keys.auth, raw, decode_message(raw).auth_offset)


def open_scoped_pdu(message: Message, keys: usm.Keys | None) -> ScopedPdu:
    """The message's scoped PDU, after checking its authentication and decrypting it."""
    if message.flags & FLAG_PRIV and not message.flags & FLAG_AUTH:
        raise ber.DecodeError("privacy without authentication")
    if not message.flags & FLAG_AUTH:
        return decode_scoped_pdu(message.scoped_data)
    if keys is None:
        raise AuthenticationFailed("the message is authenticated, but no keys were given")
    if not usm.verify(keys.auth, message.raw, message.auth_offset):
        raise AuthenticationFailed("the message's authentication parameters don't match it")
    if not message.flags & FLAG_PRIV:
        return decode_scoped_pdu(message.scoped_data)
    security = message.security
    try:
        plaintext = usm.decrypt(
            keys.priv,
            security.engine_boots,
            security.engine_time,
            security.priv_params,
            ber.expect(message.scoped_data, ber.OCTET_STRING),
        )
    except ValueError as error:
        raise ber.DecodeError(str(error)) from None
    return decode_scoped_pdu(ber.parse(plaintext))
