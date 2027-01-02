"""``netrecon-snmp dump``: walk an SNMPv3 agent and print what it exposes.

``--show values`` prints each variable, ``names`` leaves the values out, and
``summary`` prints each scalar and column once, with its instance count.
``--unknown-only`` keeps only what the bundled OID table doesn't name.
Output is tab-separated: the numeric OID, the name, the type, and the value or count.
"""

import argparse
import contextlib
import sys
from collections.abc import Callable, Iterator, Sequence

from netrecon.snmp import PROG, ber, columns, oids
from netrecon.snmp.client import Credentials, Session, SnmpError, Transport, UdpTransport
from netrecon.snmp.message import VarBind
from netrecon.snmp.oids import OidTable

SHOW_CHOICES = ("values", "names", "summary")
# Everything an agent has is under org(3), as only iso(1) has any arcs in use.
DEFAULT_ROOT = "1.3"


def value_lines(varbinds: Sequence[VarBind], table: OidTable) -> Iterator[str]:
    for varbind in varbinds:
        info = table.object_for(varbind.oid)
        yield "\t".join(
            (
                ber.format_oid(varbind.oid),
                table.name(varbind.oid),
                oids.type_name(varbind.value),
                oids.format_value(varbind.value, info, table),
            )
        )


def name_lines(varbinds: Sequence[VarBind], table: OidTable) -> Iterator[str]:
    for varbind in varbinds:
        yield "\t".join((ber.format_oid(varbind.oid), table.name(varbind.oid), oids.type_name(varbind.value)))


def summary_lines(varbinds: Sequence[VarBind], table: OidTable) -> Iterator[str]:
    types = {varbind.oid: oids.type_name(varbind.value) for varbind in varbinds}
    for column, instances in columns.group(types, table).items():
        kinds = ",".join(sorted({types[oid] for oid in instances}))
        yield "\t".join((ber.format_oid(column), table.name(column), kinds, str(len(instances))))


FORMATS: dict[str, Callable[[Sequence[VarBind], OidTable], Iterator[str]]] = {
    "values": value_lines,
    "names": name_lines,
    "summary": summary_lines,
}


def walk(session: Session, root: ber.Oid, max_repetitions: int, found: list[VarBind]) -> None:
    """Walk ``root`` into ``found``, printing progress, so what came before an error is kept."""
    print(f"[*] Walking {ber.format_oid(root)}...", file=sys.stderr, flush=True)
    for varbind in session.walk(root, max_repetitions):
        found.append(varbind)
    print(f"[+] {len(found)} variables.", file=sys.stderr, flush=True)


def main(
    args: argparse.Namespace,
    connect: Callable[[str, int], Transport] = UdpTransport,
    table: OidTable | None = None,
) -> int:
    table = table or oids.bundled()
    credentials = Credentials(args.user, args.authpass, args.privpass)
    found: list[VarBind] = []
    status = 0
    try:
        root = ber.parse_oid(args.root)
        with contextlib.closing(connect(args.host, args.port)) as transport:
            session = Session(transport, credentials, timeout=args.timeout, retries=args.retries)
            walk(session, root, args.max_repetitions, found)
    except (SnmpError, OSError, ValueError) as error:
        print(f"{PROG}: {error}", file=sys.stderr)
        if not found:
            return 1
        print(f"{PROG}: showing the {len(found)} variables walked before the error", file=sys.stderr)
        status = 1
    if args.unknown_only:
        found = [varbind for varbind in found if table.object_for(varbind.oid) is None]
    for line in FORMATS[args.show](found, table):
        print(line)
    return status
