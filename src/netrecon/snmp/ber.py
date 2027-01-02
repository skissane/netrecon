"""BER encoding and decoding (X.690) of the types SNMP uses."""

import dataclasses

INTEGER = 0x02
OCTET_STRING = 0x04
NULL = 0x05
OBJECT_IDENTIFIER = 0x06
SEQUENCE = 0x30

_HIGH_TAG_NUMBER = 0x1F
_LONG_LENGTH = 0x80
# No SNMP message comes near 2**32 bytes, so longer lengths are malformed.
_MAX_LENGTH_BYTES = 4

type Oid = tuple[int, ...]


class DecodeError(ValueError):
    """The data isn't the BER encoding expected."""


@dataclasses.dataclass(frozen=True)
class Element:
    """One decoded tag, length and value.

    ``offset`` is where the value starts in the outermost buffer decoded, so a
    caller can find a field in the original bytes."""

    tag: int
    value: bytes
    offset: int


def encode_length(length: int) -> bytes:
    if length < _LONG_LENGTH:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([_LONG_LENGTH | len(raw)]) + raw


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + encode_length(len(value)) + value


def encode_integer(value: int, tag: int = INTEGER) -> bytes:
    """A two's complement integer in the fewest bytes, which also suits the unsigned application types."""
    length = value.bit_length() // 8 + 1
    return tlv(tag, value.to_bytes(length, "big", signed=True))


def encode_octets(value: bytes, tag: int = OCTET_STRING) -> bytes:
    return tlv(tag, value)


def encode_null() -> bytes:
    return tlv(NULL, b"")


def encode_oid(oid: Oid) -> bytes:
    if len(oid) < 2 or oid[0] > 2 or (oid[0] < 2 and oid[1] >= 40) or min(oid) < 0:
        raise ValueError(f"invalid OID: {format_oid(oid)}")
    encoded = bytearray()
    for arc in (oid[0] * 40 + oid[1], *oid[2:]):
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        encoded.extend(reversed(chunk))
    return tlv(OBJECT_IDENTIFIER, bytes(encoded))


def sequence(*parts: bytes, tag: int = SEQUENCE) -> bytes:
    return tlv(tag, b"".join(parts))


def parse_oid(text: str) -> Oid:
    """An OID from dotted text, with or without a leading dot."""
    try:
        return tuple(int(arc) for arc in text.removeprefix(".").split("."))
    except ValueError:
        raise ValueError(f"invalid OID: {text!r}") from None


def format_oid(oid: Oid) -> str:
    return ".".join(str(arc) for arc in oid)


def read_element(data: bytes, pos: int = 0, base: int = 0) -> tuple[Element, int]:
    """The element at ``pos`` and the position after it.

    ``base`` is the offset of ``data`` in the outermost buffer."""
    if pos + 2 > len(data):
        raise DecodeError("truncated element")
    tag = data[pos]
    if tag & _HIGH_TAG_NUMBER == _HIGH_TAG_NUMBER:
        raise DecodeError(f"unsupported tag {tag:#04x}")
    length = data[pos + 1]
    pos += 2
    if length & _LONG_LENGTH:
        count = length & ~_LONG_LENGTH
        if not 0 < count <= _MAX_LENGTH_BYTES or pos + count > len(data):
            raise DecodeError("invalid length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise DecodeError("truncated element")
    return Element(tag, data[pos:end], base + pos), end


def parse(data: bytes, base: int = 0) -> Element:
    """The single element ``data`` holds, with ``base`` as in ``read_element``."""
    element, end = read_element(data, 0, base)
    if end != len(data):
        raise DecodeError("trailing data")
    return element


def children(element: Element, tag: int = SEQUENCE) -> list[Element]:
    """The elements inside a constructed element, which must have ``tag``."""
    value = expect(element, tag)
    result = []
    pos = 0
    while pos < len(value):
        child, pos = read_element(value, pos, element.offset)
        result.append(child)
    return result


def expect(element: Element, tag: int) -> bytes:
    if element.tag != tag:
        raise DecodeError(f"expected tag {tag:#04x}, got {element.tag:#04x}")
    return element.value


def decode_integer(element: Element, tag: int = INTEGER) -> int:
    value = expect(element, tag)
    if not value:
        raise DecodeError("empty integer")
    return int.from_bytes(value, "big", signed=True)


def decode_unsigned(element: Element, tag: int) -> int:
    """An unsigned application type, such as Counter32 or TimeTicks."""
    value = expect(element, tag)
    if not value:
        raise DecodeError("empty integer")
    return int.from_bytes(value, "big")


def decode_oid(element: Element) -> Oid:
    value = expect(element, OBJECT_IDENTIFIER)
    if not value or value[-1] & 0x80:
        raise DecodeError("truncated OID")
    arcs = []
    arc = 0
    for byte in value:
        arc = (arc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(arc)
            arc = 0
    first = min(arcs[0] // 40, 2)
    return (first, arcs[0] - first * 40, *arcs[1:])
