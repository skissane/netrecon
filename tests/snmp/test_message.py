import dataclasses

import pytest

from netrecon.snmp import ber, message, usm
from netrecon.snmp.message import Pdu, ScopedPdu, SecurityParameters, Value, VarBind

KEYS = usm.Keys(bytes(range(20)), bytes(range(20, 40)))
SECURITY = SecurityParameters(b"\x80\x00\x1f\x88\x80\x01", 2, 300, b"netrecon", b"", bytes(8))
SCOPED = ScopedPdu(
    b"\x80\x00\x1f\x88\x80\x01",
    b"",
    Pdu(
        message.RESPONSE,
        7,
        0,
        0,
        (
            VarBind((1, 3, 6, 1, 2, 1, 1, 5, 0), Value(ber.OCTET_STRING, b"lab-nas")),
            VarBind((1, 3, 6, 1, 2, 1, 1, 3, 0), Value(message.TIMETICKS, 2**32 - 1)),
            VarBind((1, 3, 6, 1, 2, 1, 1, 2, 0), Value(ber.OBJECT_IDENTIFIER, (1, 3, 6, 1, 4, 1))),
            VarBind((1, 3, 6, 1, 2, 1, 2, 1, 0), Value(ber.INTEGER, -3)),
            VarBind((1, 3, 6, 1, 2, 1, 4, 20, 1, 1), Value(message.IP_ADDRESS, bytes([192, 0, 2, 1]))),
            VarBind((1, 3, 6, 1, 2, 1, 1, 9, 0), Value(message.END_OF_MIB_VIEW, None)),
            VarBind((1, 3, 6, 1, 2, 1, 1, 8, 0), message.NULL),
        ),
    ),
)


def test_secure_then_open_round_trip() -> None:
    raw = message.secure(41, SECURITY, KEYS, SCOPED)
    decoded = message.decode_message(raw)
    assert (decoded.msg_id, decoded.max_size) == (41, message.MAX_SIZE)
    assert decoded.flags == message.FLAG_AUTH | message.FLAG_PRIV | message.FLAG_REPORTABLE
    assert decoded.security.user_name == b"netrecon"
    assert len(decoded.security.auth_params) == usm.AUTH_PARAMS_LEN
    assert message.open_scoped_pdu(decoded, KEYS) == SCOPED


def test_plaintext_round_trip() -> None:
    raw = message.encode_message(5, message.FLAG_REPORTABLE, SECURITY, message.encode_scoped_pdu(SCOPED))
    assert message.open_scoped_pdu(message.decode_message(raw), None) == SCOPED


def test_open_checks_authentication() -> None:
    raw = message.secure(41, SECURITY, KEYS, SCOPED)
    decoded = message.decode_message(raw)
    with pytest.raises(message.AuthenticationFailed, match="no keys"):
        message.open_scoped_pdu(decoded, None)
    wrong = usm.Keys(bytes(20), KEYS.priv)
    with pytest.raises(message.AuthenticationFailed, match="don't match"):
        message.open_scoped_pdu(decoded, wrong)


def test_open_with_the_wrong_privacy_key() -> None:
    decoded = message.decode_message(message.secure(41, SECURITY, KEYS, SCOPED))
    with pytest.raises(ber.DecodeError):
        message.open_scoped_pdu(decoded, usm.Keys(KEYS.auth, bytes(20)))


def test_privacy_without_authentication() -> None:
    raw = message.encode_message(5, message.FLAG_PRIV, SECURITY, ber.encode_octets(b"x"))
    with pytest.raises(ber.DecodeError, match="privacy without authentication"):
        message.open_scoped_pdu(message.decode_message(raw), KEYS)


def test_bad_salt_is_a_decode_error() -> None:
    raw = message.secure(41, SECURITY, KEYS, SCOPED)
    decoded = message.decode_message(raw)
    tampered = dataclasses.replace(decoded, security=dataclasses.replace(decoded.security, priv_params=b"short"))
    with pytest.raises(ber.DecodeError, match="8-byte salt"):
        message.open_scoped_pdu(tampered, KEYS)


def _message(version: int = 3, model: int = 3, flags: bytes = b"\x04", usm_fields: int = 6) -> bytes:
    fields = [ber.encode_octets(b"")] * usm_fields
    header = ber.sequence(
        ber.encode_integer(1), ber.encode_integer(1500), ber.encode_octets(flags), ber.encode_integer(model)
    )
    return ber.sequence(ber.encode_integer(version), header, ber.encode_octets(ber.sequence(*fields)), ber.sequence())


@pytest.mark.parametrize(
    ("raw", "error"),
    [
        (_message(version=1), "not an SNMPv3 message"),
        (_message(model=2), "not a USM message"),
        (_message(flags=b""), "msgFlags is one byte"),
        (_message(usm_fields=5), "six fields"),
        (ber.sequence(ber.encode_integer(3)), "not an SNMPv3 message"),
    ],
)
def test_decode_message_errors(raw: bytes, error: str) -> None:
    with pytest.raises(ber.DecodeError, match=error):
        message.decode_message(raw)


@pytest.mark.parametrize(
    ("pdu", "error"),
    [
        (ber.sequence(ber.encode_integer(1), tag=message.RESPONSE), "four fields"),
        (
            ber.sequence(
                ber.encode_integer(1),
                ber.encode_integer(0),
                ber.encode_integer(0),
                ber.sequence(ber.sequence(ber.encode_oid((1, 3)))),
                tag=message.RESPONSE,
            ),
            "two fields",
        ),
    ],
)
def test_decode_pdu_errors(pdu: bytes, error: str) -> None:
    with pytest.raises(ber.DecodeError, match=error):
        message.decode_pdu(ber.parse(pdu))


def test_decode_scoped_pdu_error() -> None:
    with pytest.raises(ber.DecodeError, match="three fields"):
        message.decode_scoped_pdu(ber.parse(ber.sequence(ber.encode_octets(b""))))


def test_unknown_value_types_keep_their_bytes() -> None:
    element = ber.parse(bytes.fromhex("4403010203"))
    assert message.decode_value(element) == Value(message.OPAQUE, b"\x01\x02\x03")


def test_new_id_is_positive() -> None:
    assert all(0 < message.new_id() < 2**31 for _ in range(100))
