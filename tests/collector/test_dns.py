import pytest

from netrecon.collector import dns


def test_decode_name_follows_pointers() -> None:
    # "example" at 0, "host" pointing to it at 9, and a pointer to that at 16.
    packet = b"\x07example\x00" + b"\x04host\xc0\x00" + b"\xc0\x09"
    assert dns.decode_name(packet, 9) == ("host.example", 16)
    # Two pointers in a row: the next offset is after the first.
    assert dns.decode_name(packet, 16) == ("host.example", 18)


@pytest.mark.parametrize(
    ("packet", "offset"),
    [
        (b"\x00", 1),
        (b"\x01a", 0),
        (b"\x05abc", 0),
        (b"\xc0", 0),
        (b"\xc0\x09", 0),
        (b"\x40\x00", 0),
        # The pointer at 2 goes back to a label that runs into it.
        (b"\x01a\xc0\x00", 2),
    ],
)
def test_decode_name_rejects_malformed(packet: bytes, offset: int) -> None:
    assert dns.decode_name(packet, offset) is None


def test_decode_name_length_limit() -> None:
    # 255 bytes with the terminating zero is the longest name allowed.
    longest = b"\x3f" + b"a" * 63
    assert dns.decode_name(longest * 3 + b"\x3d" + b"a" * 61 + b"\x00", 0) is not None
    assert dns.decode_name(longest * 3 + b"\x3e" + b"a" * 62 + b"\x00", 0) is None
