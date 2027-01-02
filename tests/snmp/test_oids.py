import pytest

from netrecon.snmp import ber, message, oids
from netrecon.snmp.message import Value
from netrecon.snmp.oids import OidInfo, OidTable

SYSTEM = (1, 3, 6, 1, 2, 1, 1)
UPTIME = (*SYSTEM, 3)
IF_ENTRY = (1, 3, 6, 1, 2, 1, 2, 2, 1)
TABLE = OidTable(
    {
        (1, 3): OidInfo((1, 3), "org", "node"),
        SYSTEM: OidInfo(SYSTEM, "system", "node"),
        UPTIME: OidInfo(UPTIME, "sysUpTime", "scalar", "TimeTicks"),
        (*UPTIME, 0): OidInfo((*UPTIME, 0), "sysUpTimeInstance", "node"),
        (*IF_ENTRY, 8): OidInfo((*IF_ENTRY, 8), "ifOperStatus", "column", "EnumVal", "", {1: "up", 2: "down"}),
    }
)


def test_lookup() -> None:
    assert TABLE.lookup((*IF_ENTRY, 8, 3)) == (TABLE.entries[(*IF_ENTRY, 8)], (3,))
    assert TABLE.lookup((*SYSTEM, 9, 1)) == (TABLE.entries[SYSTEM], (9, 1))
    assert TABLE.lookup((2, 5)) == (None, (2, 5))


def test_an_object_wins_over_a_deeper_node() -> None:
    assert TABLE.object_for((*UPTIME, 0)) is TABLE.entries[UPTIME]
    assert TABLE.name((*UPTIME, 0)) == "sysUpTime.0"


def test_name() -> None:
    assert TABLE.name((*IF_ENTRY, 8, 3)) == "ifOperStatus.3"
    assert TABLE.name((*SYSTEM, 9, 1)) == "system.9.1"
    assert TABLE.name(SYSTEM) == "system"
    assert TABLE.name((2, 5)) == "2.5"
    assert TABLE.object_for((*SYSTEM, 9)) is None


def test_parse_table_skips_comments_and_header() -> None:
    table = oids.parse_table(["# comment\n", "oid\tname\tsyntax\ttc\tenums\tkind\n", "\n", "1.3\torg\t\t\t\tnode\n"])
    assert list(table) == [(1, 3)]


def test_type_name() -> None:
    assert oids.type_name(Value(message.COUNTER64, 1)) == "Counter64"
    assert oids.type_name(Value(0x47, b"")) == "tag 0x47"


@pytest.mark.parametrize(
    ("data", "tc", "text"),
    [
        (b"lab-nas", "", '"lab-nas"'),
        (b'a "b"\\\n\tc', "DisplayString", '"a \\"b\\"\\\\\\n\\tc"'),
        ("café".encode(), "", '"café"'),
        (b"\x00\x01\xff", "", "00 01 ff"),
        (b"\x01\x02", "", "01 02"),
        (bytes.fromhex("02005e000001"), "PhysAddress", "02:00:5e:00:00:01"),
        (b"", "PhysAddress", '""'),
        (bytes.fromhex("07ea0c11122e3a002b0b00"), "DateAndTime", "2026-12-17 18:46:58.0 +11:00"),
        (bytes.fromhex("07ea0c11122e3a05"), "DateAndTime", "2026-12-17 18:46:58.5"),
        (bytes([192, 0, 2, 1]), "InetAddress", "192.0.2.1"),
        (bytes.fromhex("20010db8000000000000000000000001"), "InetAddressIPv6", "2001:db8::1"),
        (b"abc", "InetAddress", '"abc"'),
    ],
)
def test_format_octets(data: bytes, tc: str, text: str) -> None:
    assert oids.format_octets(data, tc) == text


@pytest.mark.parametrize(
    ("value", "info", "text"),
    [
        (Value(message.NO_SUCH_INSTANCE, None), None, "(noSuchInstance)"),
        (Value(ber.NULL, None), None, "(NULL)"),
        (Value(message.TIMETICKS, 9_006_042), None, "1d 01:01:00.42 (9006042)"),
        (Value(ber.INTEGER, 2), TABLE.entries[(*IF_ENTRY, 8)], "down(2)"),
        (Value(ber.INTEGER, 7), TABLE.entries[(*IF_ENTRY, 8)], "7"),
        (Value(message.GAUGE32, 100), None, "100"),
        (Value(message.IP_ADDRESS, bytes([198, 51, 100, 7])), None, "198.51.100.7"),
        (Value(ber.OBJECT_IDENTIFIER, (*IF_ENTRY, 8)), None, "ifOperStatus (1.3.6.1.2.1.2.2.1.8)"),
        (Value(ber.OBJECT_IDENTIFIER, (2, 5)), None, "2.5"),
        (Value(ber.OCTET_STRING, b"x"), None, '"x"'),
    ],
)
def test_format_value(value: Value, info: OidInfo | None, text: str) -> None:
    assert oids.format_value(value, info, TABLE) == text


def test_format_value_without_a_table() -> None:
    assert oids.format_value(Value(ber.OBJECT_IDENTIFIER, (1, 3, 6))) == "1.3.6"
