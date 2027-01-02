import pytest

from netrecon.snmp import ber


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        (0, "020100"),
        (127, "02017f"),
        (128, "02020080"),
        (-1, "0201ff"),
        (-129, "0202ff7f"),
        (2**32 - 1, "020500ffffffff"),
    ],
)
def test_integer(value: int, encoded: str) -> None:
    assert ber.encode_integer(value).hex() == encoded
    assert ber.decode_integer(ber.parse(bytes.fromhex(encoded))) == value


def test_unsigned() -> None:
    element = ber.parse(bytes.fromhex("4305ffffffffff"))
    assert ber.decode_unsigned(element, 0x43) == 2**40 - 1


@pytest.mark.parametrize(
    ("oid", "encoded"),
    [
        ("1.3.6.1.2.1.1.5.0", "06082b06010201010500"),
        ("1.3.6.1.4.1.8072.3.2.10", "060a2b06010401bf0803020a"),
        ("2.999.3", "0603883703"),
        ("0.39", "060127"),
    ],
)
def test_oid(oid: str, encoded: str) -> None:
    parsed = ber.parse_oid(oid)
    assert ber.encode_oid(parsed).hex() == encoded
    assert ber.decode_oid(ber.parse(bytes.fromhex(encoded))) == parsed
    assert ber.format_oid(parsed) == oid


@pytest.mark.parametrize("oid", [(1,), (3, 1), (1, 40), (1, 3, -1)])
def test_rejects_invalid_oid(oid: ber.Oid) -> None:
    with pytest.raises(ValueError, match="invalid OID"):
        ber.encode_oid(oid)


def test_parse_oid() -> None:
    assert ber.parse_oid(".1.3.6") == (1, 3, 6)
    with pytest.raises(ValueError, match="invalid OID"):
        ber.parse_oid("1.3.x")


def test_long_length() -> None:
    value = bytes(300)
    encoded = ber.encode_octets(value)
    assert encoded[:4].hex() == "0482012c"
    element = ber.parse(encoded)
    assert (element.value, element.offset) == (value, 4)


def test_children_and_offsets() -> None:
    encoded = ber.sequence(ber.encode_integer(5), ber.sequence(ber.encode_octets(b"ab")), ber.encode_null())
    first, inner, null = ber.children(ber.parse(encoded))
    assert ber.decode_integer(first) == 5
    (octets,) = ber.children(inner)
    assert encoded[octets.offset : octets.offset + 2] == b"ab"
    assert (null.tag, null.value) == (ber.NULL, b"")


@pytest.mark.parametrize(
    ("data", "error"),
    [
        ("02", "truncated element"),
        ("0203ff", "truncated element"),
        ("1f0100", "unsupported tag"),
        ("0480", "invalid length"),
        ("0485ffffffffff", "invalid length"),
        ("020100ff", "trailing data"),
    ],
)
def test_decode_errors(data: str, error: str) -> None:
    with pytest.raises(ber.DecodeError, match=error):
        ber.parse(bytes.fromhex(data))


@pytest.mark.parametrize(
    ("data", "error"),
    [
        ("0200", "empty integer"),
        ("0400", "expected tag 0x02, got 0x04"),
        ("060181", "truncated OID"),
        ("0600", "truncated OID"),
    ],
)
def test_value_errors(data: str, error: str) -> None:
    element = ber.parse(bytes.fromhex(data))
    with pytest.raises(ber.DecodeError, match=error):
        if error == "truncated OID":
            ber.decode_oid(element)
        else:
            ber.decode_integer(element)


def test_empty_unsigned() -> None:
    with pytest.raises(ber.DecodeError, match="empty integer"):
        ber.decode_unsigned(ber.parse(bytes.fromhex("4100")), 0x41)
