"""The bundled OID table (``oids.tsv``, made by ``mibtree``) and how values are shown with it."""

import dataclasses
import functools
import ipaddress
import struct
from collections.abc import Iterable, Mapping
from importlib import resources

from netrecon.snmp import ber, message
from netrecon.snmp.ber import Oid
from netrecon.snmp.message import Value

OBJECT_KINDS = frozenset({"scalar", "column"})

TYPE_NAMES = {
    ber.INTEGER: "INTEGER",
    ber.OCTET_STRING: "STRING",
    ber.NULL: "NULL",
    ber.OBJECT_IDENTIFIER: "OID",
    message.IP_ADDRESS: "IpAddress",
    message.COUNTER32: "Counter32",
    message.GAUGE32: "Gauge32",
    message.TIMETICKS: "Timeticks",
    message.OPAQUE: "Opaque",
    message.COUNTER64: "Counter64",
    message.NO_SUCH_OBJECT: "noSuchObject",
    message.NO_SUCH_INSTANCE: "noSuchInstance",
    message.END_OF_MIB_VIEW: "endOfMibView",
}

_MAC_TCS = frozenset({"PhysAddress", "MacAddress"})
_ADDRESS_TCS = frozenset({"InetAddress", "InetAddressIPv4", "InetAddressIPv6", "Ipv6Address"})
_ESCAPES = str.maketrans({"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"})
# DateAndTime's lengths without and with a UTC offset (RFC 2579).
_DATE_AND_TIME_LENGTHS = (8, 11)


@dataclasses.dataclass(frozen=True)
class OidInfo:
    oid: Oid
    name: str
    kind: str
    syntax: str = ""
    tc: str = ""
    enums: Mapping[int, str] = dataclasses.field(default_factory=dict)

    @property
    def is_object(self) -> bool:
        """A scalar or column, rather than a subtree."""
        return self.kind in OBJECT_KINDS


def parse_table(lines: Iterable[str]) -> dict[Oid, OidInfo]:
    table = {}
    for line in lines:
        if line.startswith(("#", "oid\t")) or not line.strip():
            continue
        oid, name, syntax, tc, enums, kind = line.rstrip("\n").split("\t")
        labels = {}
        for pair in enums.split():
            number, label = pair.split("=", 1)
            labels[int(number)] = label
        parsed = ber.parse_oid(oid)
        table[parsed] = OidInfo(parsed, name, kind, syntax, tc, labels)
    return table


class OidTable:
    def __init__(self, entries: Mapping[Oid, OidInfo]) -> None:
        self.entries = entries

    def lookup(self, oid: Oid) -> tuple[OidInfo | None, Oid]:
        """The entry that ``oid`` is or is under, and the arcs after it.

        A scalar or column wins over a deeper subtree node, as some MIBs name an
        instance: SNMPv2-MIB's sysUpTimeInstance is sysUpTime.0."""
        deepest: tuple[OidInfo | None, Oid] = (None, oid)
        for length in range(len(oid), 0, -1):
            info = self.entries.get(oid[:length])
            if info is None:
                continue
            if info.is_object:
                return info, oid[length:]
            if deepest[0] is None:
                deepest = (info, oid[length:])
        return deepest

    def object_for(self, oid: Oid) -> OidInfo | None:
        """The scalar or column ``oid`` is an instance of, or None if the table doesn't know it."""
        info, _ = self.lookup(oid)
        return info if info is not None and info.is_object else None

    def name(self, oid: Oid) -> str:
        """``oid`` by its deepest known name and the arcs after it, such as ``ifDescr.2``."""
        info, rest = self.lookup(oid)
        if info is None:
            return ber.format_oid(oid)
        return ".".join((info.name, *(str(arc) for arc in rest)))


@functools.cache
def bundled() -> OidTable:
    """The table generated from net-snmp's MIBs."""
    text = resources.files("netrecon.snmp").joinpath("oids.tsv").read_text()
    return OidTable(parse_table(text.splitlines()))


def type_name(value: Value) -> str:
    return TYPE_NAMES.get(value.tag, f"tag {value.tag:#04x}")


def format_timeticks(ticks: int) -> str:
    """Hundredths of a second as days, hours, minutes and seconds."""
    seconds, hundredths = divmod(ticks, 100)
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    return f"{days}d {hours:02}:{minutes:02}:{seconds:02}.{hundredths:02}"


def format_octets(data: bytes, tc: str = "") -> str:
    """An OCTET STRING as the textual convention suggests: text if it's printable, otherwise hex."""
    if tc in _MAC_TCS and data:
        return ":".join(f"{byte:02x}" for byte in data)
    if tc == "DateAndTime" and len(data) in _DATE_AND_TIME_LENGTHS:
        return format_date_and_time(data)
    if tc in _ADDRESS_TCS and len(data) in (4, 16):
        return str(ipaddress.ip_address(data))
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return data.hex(" ")
    if not all(char.isprintable() or char in "\t\n\r" for char in text):
        return data.hex(" ")
    return f'"{text.translate(_ESCAPES)}"'


def format_date_and_time(data: bytes) -> str:
    year, month, day, hour, minute, second, tenths = struct.unpack_from("!HBBBBBB", data)
    text = f"{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{tenths}"
    if len(data) == _DATE_AND_TIME_LENGTHS[1]:
        sign, offset_hours, offset_minutes = chr(data[8]), data[9], data[10]
        text += f" {sign}{offset_hours:02}:{offset_minutes:02}"
    return text


def format_value(value: Value, info: OidInfo | None = None, table: OidTable | None = None) -> str:
    """A value for people to read, using what the table knows about its object."""
    data = value.data
    if value.is_exception or data is None:
        return f"({type_name(value)})"
    if isinstance(data, tuple):
        name = table.name(data) if table is not None else ber.format_oid(data)
        numeric = ber.format_oid(data)
        return numeric if name == numeric else f"{name} ({numeric})"
    if isinstance(data, int):
        if value.tag == message.TIMETICKS:
            return f"{format_timeticks(data)} ({data})"
        if info is not None and data in info.enums:
            return f"{info.enums[data]}({data})"
        return str(data)
    if value.tag == message.IP_ADDRESS and len(data) == 4:
        return str(ipaddress.ip_address(data))
    return format_octets(data, info.tc if info is not None else "")
