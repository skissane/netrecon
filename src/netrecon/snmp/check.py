"""``netrecon-snmp check``: authenticate to an SNMPv3 agent and read its system group."""

import argparse
import contextlib
import sys
from collections.abc import Callable

from netrecon.snmp import PROG, ber, message
from netrecon.snmp.client import Credentials, NoReply, Session, SnmpError, Transport, UdpTransport
from netrecon.snmp.message import Value

# SNMPv2-MIB's system group scalars.
SYSTEM_SCALARS = (
    ("sysName", (1, 3, 6, 1, 2, 1, 1, 5, 0)),
    ("sysDescr", (1, 3, 6, 1, 2, 1, 1, 1, 0)),
    ("sysObjectID", (1, 3, 6, 1, 2, 1, 1, 2, 0)),
    ("sysUpTime", (1, 3, 6, 1, 2, 1, 1, 3, 0)),
)

_EXCEPTION_NAMES = {
    message.NO_SUCH_OBJECT: "noSuchObject",
    message.NO_SUCH_INSTANCE: "noSuchInstance",
    message.END_OF_MIB_VIEW: "endOfMibView",
}


def format_timeticks(ticks: int) -> str:
    """Hundredths of a second as days, hours, minutes and seconds."""
    seconds, hundredths = divmod(ticks, 100)
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    return f"{days}d {hours:02}:{minutes:02}:{seconds:02}.{hundredths:02}"


def format_value(value: Value) -> str:
    if value.is_exception:
        return f"({_EXCEPTION_NAMES[value.tag]})"
    data = value.data
    if value.tag == message.TIMETICKS and isinstance(data, int):
        return format_timeticks(data)
    if isinstance(data, bytes):
        return data.decode(errors="backslashreplace")
    if isinstance(data, tuple):
        return ber.format_oid(data)
    return str(data)


def main(args: argparse.Namespace, connect: Callable[[str, int], Transport] = UdpTransport) -> int:
    credentials = Credentials(args.user, args.authpass, args.privpass)
    try:
        with contextlib.closing(connect(args.host, args.port)) as transport:
            session = Session(transport, credentials, timeout=args.timeout, retries=args.retries)
            print(f"[*] Discovering the SNMP engine on {args.host}:{args.port}...", flush=True)
            engine = session.discover()
            print(f"[+] Engine {engine.engine_id.hex()}, booted {engine.boots} times, up {engine.time} s.", flush=True)
            try:
                varbinds = session.get([oid for _, oid in SYSTEM_SCALARS])
            except NoReply:
                # net-snmp drops a request it can't decrypt without replying.
                raise NoReply("no reply to the authenticated request: wrong privacy passphrase?") from None
    except (SnmpError, OSError) as error:
        print(f"{PROG}: {error}", file=sys.stderr)
        return 1
    print(f"[+] Authenticated as {args.user} with SHA and AES.")
    for (name, _), varbind in zip(SYSTEM_SCALARS, varbinds, strict=True):
        print(f"    {name}: {format_value(varbind.value)}")
    return 0
