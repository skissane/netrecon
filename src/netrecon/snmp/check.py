"""``netrecon-snmp check``: authenticate to an SNMPv3 agent and read its system group."""

import argparse
import contextlib
import sys
from collections.abc import Callable

from netrecon.snmp import PROG, oids
from netrecon.snmp.client import Credentials, NoReply, Session, SnmpError, Transport, UdpTransport

# SNMPv2-MIB's system group scalars.
SYSTEM_SCALARS = (
    ("sysName", (1, 3, 6, 1, 2, 1, 1, 5, 0)),
    ("sysDescr", (1, 3, 6, 1, 2, 1, 1, 1, 0)),
    ("sysObjectID", (1, 3, 6, 1, 2, 1, 1, 2, 0)),
    ("sysUpTime", (1, 3, 6, 1, 2, 1, 1, 3, 0)),
)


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
    table = oids.bundled()
    for (name, _), varbind in zip(SYSTEM_SCALARS, varbinds, strict=True):
        print(f"    {name}: {oids.format_value(varbind.value, table.object_for(varbind.oid), table)}")
    return 0
