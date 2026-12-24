"""Reads and writes DNS messages (RFC 1035), as reverse DNS, mDNS and NetBIOS (RFC 1002) share the format."""

import dataclasses
import struct
from collections.abc import Callable, Iterator

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
CLASS_IN = 1

_HEADER_LEN = 12
_FLAG_RESPONSE = 0x8000
_FLAG_RCODE_MASK = 0x000F

_MAX_NAME_BYTES = 255
_MAX_LABEL_BYTES = 63
_MAX_LABELS = 128

# The name at an offset and the offset after it, or None if it's malformed.
type NameReader = Callable[[bytes, int], tuple[str, int] | None]


class MalformedMessage(ValueError):
    """The packet is truncated, or a name in it is malformed."""


@dataclasses.dataclass(frozen=True)
class Record:
    """One resource record. Its data is ``packet[start:end]``, as names in it can point elsewhere in the packet."""

    name: str
    type: int
    # Includes mDNS's cache-flush bit.
    raw_class: int
    ttl: int
    start: int
    end: int


@dataclasses.dataclass(frozen=True)
class Response:
    """A successful response's header and questions, with its records still to be read."""

    packet: bytes
    query_id: int
    questions: tuple[str, ...]
    answer_count: int
    authority_count: int
    additional_count: int
    records_start: int
    read_name: NameReader

    def records(self, count: int) -> Iterator[Record]:
        """The first ``count`` records: answers, then authority, then additional ones.

        Raises ``MalformedMessage`` on reaching a malformed one."""
        offset = self.records_start
        for _ in range(count):
            name, offset = _name_at(self.packet, offset, 10, self.read_name)
            rr_type, raw_class, ttl, length = struct.unpack_from("!HHIH", self.packet, offset)
            start = offset + 10
            offset = start + length
            if offset > len(self.packet):
                raise MalformedMessage("truncated record")
            yield Record(name, rr_type, raw_class, ttl, start, offset)


def encode_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 wire format (length-prefixed labels
    terminated by a zero root label)."""
    stripped = name.removesuffix(".")
    if not stripped:
        raise ValueError("DNS name must not be empty")
    encoded = bytearray()
    for label in stripped.split("."):
        try:
            raw_label = label.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError(f"DNS label must be ASCII: {label!r}") from error
        if not (1 <= len(raw_label) <= _MAX_LABEL_BYTES):
            raise ValueError(f"DNS label length must be 1..{_MAX_LABEL_BYTES}, got {len(raw_label)}")
        encoded.append(len(raw_label))
        encoded.extend(raw_label)
    encoded.append(0)
    if len(encoded) > _MAX_NAME_BYTES:
        raise ValueError(f"DNS name exceeds {_MAX_NAME_BYTES} wire bytes: {len(encoded)}")
    return bytes(encoded)


def decode_name(packet: bytes, offset: int) -> tuple[str, int] | None:
    """Decode an RFC 1035 domain name (including compression pointers) starting
    at ``offset``, returning ``(name, next_offset)`` or ``None`` if malformed."""
    length = len(packet)
    if offset < 0 or offset >= length:
        return None

    labels: list[str] = []
    visited: set[int] = set()
    pos = offset
    next_offset: int | None = None
    wire_bytes = 0

    while pos < length:
        if pos in visited:
            return None
        visited.add(pos)

        label_len = packet[pos]
        if label_len == 0:
            wire_bytes += 1
            if wire_bytes > _MAX_NAME_BYTES:
                return None
            if next_offset is None:
                next_offset = pos + 1
            return ".".join(labels), next_offset

        label_type = label_len & 0xC0
        if label_type == 0xC0:
            if pos + 2 > length:
                return None
            pointer = ((label_len & 0x3F) << 8) | packet[pos + 1]
            if pointer >= length or pointer in visited:
                return None
            if next_offset is None:
                next_offset = pos + 2
            pos = pointer
            continue

        if label_type != 0:
            return None

        label_start = pos + 1
        label_end = label_start + label_len
        if label_end > length:
            return None
        wire_bytes += 1 + label_len
        if wire_bytes >= _MAX_NAME_BYTES or len(labels) >= _MAX_LABELS:
            return None
        labels.append(packet[label_start:label_end].decode("utf-8", errors="replace"))
        pos = label_end

    return None


def _name_at(packet: bytes, offset: int, following: int, read_name: NameReader) -> tuple[str, int]:
    """The name at ``offset`` and the offset after it, where ``following`` more bytes must be."""
    decoded = read_name(packet, offset)
    if decoded is None or decoded[1] + following > len(packet):
        raise MalformedMessage("malformed name")
    return decoded


def read_response(packet: bytes, *, read_name: NameReader = decode_name) -> Response | None:
    """``packet``'s header and questions, or None unless it's a successful response.

    Raises ``MalformedMessage`` if a question is malformed."""
    if len(packet) < _HEADER_LEN:
        return None
    query_id, flags, questions, answers, authority, additional = struct.unpack_from("!HHHHHH", packet, 0)
    if not flags & _FLAG_RESPONSE or flags & _FLAG_RCODE_MASK:
        return None
    names: list[str] = []
    offset = _HEADER_LEN
    for _ in range(questions):
        name, offset = _name_at(packet, offset, 4, read_name)
        names.append(name)
        offset += 4
    return Response(packet, query_id, tuple(names), answers, authority, additional, offset, read_name)
